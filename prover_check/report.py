from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import ScanResult
from .scoring import compute_score, verdict


def build_report(player: str, result: ScanResult, signatures_version: int,
                 elevated: bool | None = None) -> dict:
    score = compute_score(result.findings)
    findings_sorted = sorted(result.findings, key=lambda f: -f.weight)
    return {
        "product": "Prover Check",
        "version": __version__,
        "player": player,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "signatures_version": signatures_version,
        "consent": "scan run locally with player's voluntary consent",
        "elevated": elevated,
        "score": score,
        "verdict": verdict(score),
        "findings": [f.to_dict() for f in findings_sorted],
        "inventory": result.inventory,
        "scanned_paths": result.scanned_paths,
        "notes": result.notes,
        "errors": result.errors,
    }


def write_json(report: dict, path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


def write_html(report: dict, path: str | Path) -> None:
    def e(v) -> str:
        return html.escape(str(v))

    rows = "".join(
        "<tr>"
        f"<td>{e(f['weight'])}</td>"
        f"<td>{e(f['category'])}</td>"
        f"<td><b>{e(f['name'])}</b><br><small>{e(f.get('evidence', ''))}</small></td>"
        f"<td><code>{e(f.get('path', ''))}</code></td>"
        f"<td>{e(f.get('modified', ''))}</td>"
        f"<td><code>{e(f.get('sha256', '')[:16])}</code></td>"
        "</tr>"
        for f in report["findings"]
    ) or '<tr><td colspan="6">Находок нет.</td></tr>'

    mods = "".join(
        f"<tr><td>{e(m['name'])}</td><td>{e(m.get('size', ''))}</td>"
        f"<td><code>{e(m.get('sha256', '')[:16])}</code></td><td>{e(m.get('modified', ''))}</td></tr>"
        for m in report["inventory"].get("mods", [])
    ) or '<tr><td colspan="4">Моды не найдены.</td></tr>'

    procs = "".join(
        f"<tr><td>{e(p['name'])}</td><td>{e(p.get('pid', ''))}</td>"
        f"<td><code>{e(p.get('cmdline', ''))}</code></td></tr>"
        for p in report["inventory"].get("java_processes", [])
    ) or '<tr><td colspan="3">Java-процессы не найдены.</td></tr>'

    packs = ", ".join(
        e(p["name"]) for p in report["inventory"].get("resourcepacks", [])) or "—"
    notes = "".join(f"<li>{e(n)}</li>" for n in report.get("notes", []))
    errors = "".join(f"<li>{e(n)}</li>" for n in report.get("errors", []))

    doc = f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<title>Prover Check — отчёт</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;margin:2rem;color:#222}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:.9rem}}
.score{{font-size:2.2rem;font-weight:700}}
small{{color:#555}} code{{word-break:break-all}}
</style></head><body>
<h1>Prover Check — отчёт проверки ПК</h1>
<p>Игрок: <b>{e(report['player'])}</b> · Время: {e(report['scanned_at'])} ·
версия сканера: {e(report['version'])} · сигнатуры v{e(report['signatures_version'])}</p>
<p class="score">{e(report['score'])} / 100</p>
<p><b>{e(report['verdict'])}</b></p>
<h2>Находки</h2>
<table><tr><th>Вес</th><th>Тип</th><th>Сигнатура</th><th>Путь</th><th>Изменён</th><th>SHA-256…</th></tr>
{rows}</table>
<h2>Моды (.jar)</h2>
<table><tr><th>Файл</th><th>Размер</th><th>SHA-256…</th><th>Изменён</th></tr>{mods}</table>
<h2>Java-процессы</h2>
<table><tr><th>Процесс</th><th>PID</th><th>Командная строка</th></tr>{procs}</table>
<p>Ресурспаки: {packs}</p>
<p>Проверенные пути: <code>{e('; '.join(report.get('scanned_paths', [])))}</code></p>
<h2>Примечания</h2><ul>{notes}</ul>
<h2>Ошибки доступа</h2><ul>{errors or '<li>нет</li>'}</ul>
<p><small>Скоринг — не вердикт: решение принимает стафф после ручной проверки.
Проверка добровольная; пароли, куки и личные файлы не собирались.</small></p>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")


def print_console(report: dict) -> None:
    line = "=" * 60
    print(line)
    print(f"Prover Check v{report['version']} | игрок: {report['player'] or '—'}")
    print(f"Скоринг: {report['score']} / 100 — {report['verdict']}")
    print(line)
    if report["findings"]:
        for f in report["findings"]:
            print(f"[{f['weight']:>3}] {f['name']}")
            if f.get("path"):
                print(f"      {f['path']}")
            if f.get("evidence"):
                print(f"      {f['evidence']}")
    else:
        print("Находок нет.")
    if report.get("notes"):
        print("\nПримечания:")
        for n in report["notes"]:
            print(f"  - {n}")
    if report.get("errors"):
        print("\nОшибки/недоступно:")
        for n in report["errors"]:
            print(f"  - {n}")


def write_text(report: dict, path) -> None:
    """Текстовый отчёт (.txt) — формат как у скриншар-тулов: легко кидать в Discord/ЛС."""
    lines: list[str] = []
    lines.append("=" * 70)
    lines.append("Prover Check — отчёт проверки ПК (RASTMI/RustMe)")
    lines.append("=" * 70)
    lines.append(f"Игрок:        {report.get('player') or '—'}")
    lines.append(f"Время:        {report.get('scanned_at', '')}")
    lines.append(f"Версия:       {report.get('version', '')} (сигнатуры v{report.get('signatures_version', '')})")
    lines.append(f"Права админа: {report.get('elevated')}")
    lines.append(f"Скоринг:      {report.get('score')} / 100")
    lines.append(f"Вердикт:      {report.get('verdict', '')}")
    lines.append("")
    lines.append(f"НАХОДКИ ({len(report.get('findings', []))}):")
    lines.append("-" * 70)
    if not report.get("findings"):
        lines.append("  (нет)")
    for f in report.get("findings", []):
        lines.append(f"[{f.get('weight')}] [{f.get('category')}] {f.get('name')}")
        if f.get("path"):
            lines.append(f"    Путь:    {f['path']}")
        if f.get("modified"):
            lines.append(f"    Изменён: {f['modified']}")
        if f.get("sha256"):
            lines.append(f"    SHA-256: {f['sha256']}")
        if f.get("evidence"):
            lines.append(f"    {f['evidence']}")
    inv = report.get("inventory", {})
    if inv.get("mods"):
        lines.append("")
        lines.append(f"МОДЫ ({len(inv['mods'])}):")
        for m in inv["mods"]:
            lines.append(f"  - {m.get('name')}  sha256:{str(m.get('sha256',''))[:16]}  {m.get('modified','')}")
    if inv.get("java_processes"):
        lines.append("")
        lines.append("JAVA-ПРОЦЕССЫ:")
        for p in inv["java_processes"]:
            lines.append(f"  - PID {p.get('pid')} {p.get('name')}: {str(p.get('cmdline',''))[:200]}")
    if inv.get("artifact_files"):
        lines.append("")
        lines.append(f"СЛЕДЫ ЗАПУСКА ({len(inv['artifact_files'])}):")
        for a in inv["artifact_files"][:100]:
            lines.append(f"  - [{a.get('kind')}] {a.get('name')}  {a.get('modified','')}")
    if inv.get("services"):
        lines.append("")
        lines.append("ПОДОЗРИТЕЛЬНЫЕ СЛУЖБЫ/ДРАЙВЕРЫ:")
        for s in inv["services"]:
            lines.append(f"  - {s.get('name')} ({s.get('state','')}) {s.get('display','')}")
    if inv.get("usb_devices"):
        lines.append("")
        lines.append(f"USB-УСТРОЙСТВА В ИСТОРИИ ({len(inv['usb_devices'])}):")
        for d in inv["usb_devices"]:
            lines.append(f"  - VID_{d.get('vid')} PID_{d.get('pid')} serial={d.get('serial')}")
    if inv.get("alt_accounts"):
        lines.append("")
        lines.append("ПРОФИЛИ/АЛЬТ-АККАУНТЫ:")
        for a in inv["alt_accounts"]:
            lines.append(f"  - {a.get('account')}  ({a.get('source','')})")
    if inv.get("scripts"):
        lines.append("")
        lines.append("СКРИПТЫ/МАКРОСЫ:")
        for s in inv["scripts"]:
            lines.append(f"  - {s.get('path')}  {s.get('modified','')}")
    if report.get("notes"):
        lines.append("")
        lines.append("ПРИМЕЧАНИЯ:")
        for n in report["notes"]:
            lines.append(f"  - {n}")
    if report.get("errors"):
        lines.append("")
        lines.append("ОШИБКИ ДОСТУПА:")
        for n in report["errors"]:
            lines.append(f"  - {n}")
    lines.append("")
    lines.append("Скоринг — не вердикт: решение принимает стафф после ручной проверки.")
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
