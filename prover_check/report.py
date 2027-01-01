from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import ScanResult
from .scoring import compute_score, verdict


def build_report(player: str, result: ScanResult, signatures_version: int) -> dict:
    score = compute_score(result.findings)
    findings_sorted = sorted(result.findings, key=lambda f: -f.weight)
    return {
        "product": "Prover Check",
        "version": __version__,
        "player": player,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "signatures_version": signatures_version,
        "consent": "scan run locally with player's voluntary consent",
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
