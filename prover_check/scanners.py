"""Коллекторы проверки ПК.

Приватность: сканируются только явно переданные папки. Хэши считаются
только для исполняемых/архивных типов файлов и только до лимита размера.
У JAR-архивов читается лишь список записей (имена), код не выполняется
и содержимое файлов игрока не вычитывается.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding, ScanResult
from .signatures import SignatureDB

SUSPICIOUS_EXTS = {
    ".exe", ".dll", ".jar", ".zip", ".rar", ".7z",
    ".bat", ".ps1", ".scr", ".msi", ".sys",
}
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__",
    "System Volume Information", "$Recycle.Bin",
}


def iso_mtime(path: Path) -> str:
    try:
        ts = path.stat().st_mtime
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except OSError:
        return ""


def sha256_file(path: Path, limit_mb: int) -> tuple[str, bool]:
    """Возвращает (хэш, помещался ли файл в лимит)."""
    try:
        size = path.stat().st_size
    except OSError:
        return "", False
    if size > limit_mb * 1024 * 1024:
        return "", False
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return "", False
    return h.hexdigest(), True


def _check_jar_entries(path: Path, db: SignatureDB, result: ScanResult, sha: str) -> None:
    """Имена записей внутри JAR/ZIP: ищем ключевые слова семейств читов."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()[:2000]
    except (zipfile.BadZipFile, OSError):
        return
    for sig in db.match_jar_entries(names):
        result.add(Finding(
            category="jar",
            name=sig["name"],
            weight=int(sig["weight"]),
            path=str(path),
            evidence=f"В архиве найдены записи, содержащие «{sig['keyword']}»",
            sha256=sha,
            modified=iso_mtime(path),
        ))


def scan_tree(root: str | Path, db: SignatureDB, result: ScanResult,
              max_files: int = 5000, max_hash_mb: int = 200,
              record_inventory: bool = False, progress_callback=None) -> None:
    """Рекурсивно сканирует папку на подозрительные файлы."""
    root = Path(root)
    if not root.is_dir():
        result.errors.append(f"Папка не найдена или недоступна: {root}")
        return
    result.scanned_paths.append(str(root))
    seen_folders: set[str] = set()
    count = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        current = Path(dirpath)

        # Папка как таковая (например, C:\Meriada)
        if current != root and str(current) not in seen_folders:
            seen_folders.add(str(current))
            for sig in db.match_folder(current.name):
                result.add(Finding(
                    category="folder",
                    name=sig["name"],
                    weight=int(sig["weight"]),
                    path=str(current),
                    evidence=sig.get("note", ""),
                    modified=iso_mtime(current),
                ))

        for fname in filenames:
            if count >= max_files:
                result.notes.append(f"Достигнут лимит файлов ({max_files}) в {root}")
                return
            path = current / fname
            if path.suffix.lower() not in SUSPICIOUS_EXTS:
                continue
            count += 1
            if progress_callback is not None and count % 200 == 0:
                progress_callback(f"Сканирование файлов: проверено {count}...")

            sha, within_limit = sha256_file(path, max_hash_mb)
            if not within_limit and path.stat().st_size > max_hash_mb * 1024 * 1024:
                result.notes.append(f"Файл пропущен из-за размера для хэша: {path}")

            if record_inventory:
                result.inventory["mods"].append({
                    "name": fname,
                    "path": str(path),
                    "size": path.stat().st_size if path.exists() else 0,
                    "sha256": sha,
                    "modified": iso_mtime(path),
                })

            # 1) точный хэш известной сигнатуры
            if sha:
                hit = db.match_hash(sha)
                if hit:
                    result.add(Finding(
                        category="hash",
                        name=hit.get("name", "Известный чит по хэшу"),
                        weight=int(hit.get("weight", 95)),
                        path=str(path),
                        evidence=hit.get("note", "SHA-256 совпал с базой сигнатур"),
                        sha256=sha,
                        modified=iso_mtime(path),
                    ))
                    continue

            # 2) whitelist легитимных модов — без находок по именам
            if db.is_whitelisted_file(fname):
                continue

            # 3) паттерны имени файла
            # Generic Loader.exe дополнительно проверяем на пару Loader+DLL в той же папке.
            for sig in db.match_file(fname, str(path)):
                result.add(Finding(
                    category="file",
                    name=sig["name"],
                    weight=int(sig["weight"]),
                    path=str(path),
                    evidence=sig.get("note", ""),
                    sha256=sha,
                    modified=iso_mtime(path),
                ))

            if fname.lower() == "loader.exe":
                siblings = {p.name.lower() for p in current.iterdir() if p.is_file()}
                dlls = [s for s in siblings if s.endswith(".dll")]
                w = 45 if dlls else 25
                result.add(Finding(
                    category="file",
                    name="Loader.exe" + (" + DLL рядом" if dlls else " (generic)"),
                    weight=w,
                    path=str(path),
                    evidence=(
                        "Loader.exe и DLL в одной папке — типичная связка DLL-читов под лаунчер"
                        if dlls else
                        "Generic-имя Loader.exe: вес вырастет, если рядом DLL или папка с именем чита"
                    ),
                    sha256=sha,
                    modified=iso_mtime(path),
                ))

            # 4) содержимое JAR (только имена записей)
            if path.suffix.lower() == ".jar":
                _check_jar_entries(path, db, result, sha)


def scan_json_for_jvm(path: Path, db: SignatureDB, result: ScanResult) -> None:
    """Ищет JVM-флаги в launcher_profiles.json / версионных JSON."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return
    for sig in db.match_jvm_flags(text):
        result.add(Finding(
            category="jvm",
            name=sig["name"],
            weight=int(sig["weight"]),
            path=str(path),
            evidence=sig.get("note", f"Найден флаг {sig['flag']}"),
        ))


def scan_minecraft_dir(mc_dir: str | Path, db: SignatureDB, result: ScanResult,
                       max_files: int = 5000, max_hash_mb: int = 200,
                       progress_callback=None) -> None:
    """Сканирует одну папку .minecraft (или папку лаунчера)."""
    mc = Path(mc_dir)
    if not mc.is_dir():
        result.errors.append(f"Папка Minecraft не найдена: {mc}")
        return
    result.scanned_paths.append(str(mc))

    mods = mc / "mods"
    if mods.is_dir():
        scan_tree(mods, db, result, max_files=max_files,
                  max_hash_mb=max_hash_mb, record_inventory=True,
                  progress_callback=progress_callback)

    packs = mc / "resourcepacks"
    if packs.is_dir():
        for p in sorted(packs.iterdir()):
            result.inventory["resourcepacks"].append({
                "name": p.name, "modified": iso_mtime(p),
            })

    versions = mc / "versions"
    if versions.is_dir():
        for p in sorted(versions.iterdir()):
            result.inventory["versions"].append(p.name)
            for jf in p.glob("*.json"):
                scan_json_for_jvm(jf, db, result)

    profile = mc / "launcher_profiles.json"
    if profile.is_file():
        scan_json_for_jvm(profile, db, result)

    # Файлы чита в корне самой папки клиента (не версии/моды)
    for p in mc.iterdir():
        if p.is_file() and p.suffix.lower() in SUSPICIOUS_EXTS and not db.is_whitelisted_file(p.name):
            for sig in db.match_file(p.name, str(p)):
                result.add(Finding(
                    category="file", name=sig["name"], weight=int(sig["weight"]),
                    path=str(p), evidence=sig.get("note", ""), modified=iso_mtime(p),
                ))


def list_processes() -> list[dict]:
    """Список процессов: psutil, если есть; иначе fallback по ОС."""
    try:
        import psutil  # type: ignore
    except ImportError:
        return _list_processes_fallback()
    out = []
    for proc in psutil.process_iter(["name", "exe", "cmdline"]):
        try:
            info = proc.info
            out.append({
                "name": info.get("name") or "",
                "exe": info.get("exe") or "",
                "cmdline": " ".join(info.get("cmdline") or [])[:1000],
                "pid": proc.pid,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return out


def _list_processes_fallback() -> list[dict]:
    out = []
    if sys.platform.startswith("win"):
        try:
            raw = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=30, check=False,
            ).stdout
            for row in csv.reader(io.StringIO(raw)):
                if len(row) >= 2:
                    out.append({"name": row[0], "exe": "", "cmdline": "", "pid": row[1]})
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        proc_root = Path("/proc")
        if proc_root.is_dir():
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(
                        encoding="utf-8", errors="ignore")
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                except OSError:
                    continue
                out.append({"name": comm, "exe": "", "cmdline": cmdline[:1000], "pid": entry.name})
    return out


def scan_processes(db: SignatureDB, result: ScanResult) -> None:
    procs = list_processes()
    result.notes.append(f"Процессов в системе на момент проверки: {len(procs)}")
    for proc in procs:
        name = proc.get("name", "")
        exe = proc.get("exe", "")
        cmdline = proc.get("cmdline", "")
        haystacks = [name, Path(exe).name if exe else ""]
        matched = []
        for h in haystacks:
            if h:
                matched.extend(db.match_process(h))
        seen = set()
        for sig in matched:
            if sig["name"] in seen:
                continue
            seen.add(sig["name"])
            finding = Finding(
                category="process",
                name=sig["name"],
                weight=int(sig["weight"]),
                path=exe,
                evidence=f"Процесс запущен (PID {proc.get('pid')})",
            )
            result.add(finding)
            result.inventory["suspicious_processes"].append(
                {"name": name, "pid": proc.get("pid"), "exe": exe})

        if "java" in name.lower() or "javaw" in name.lower():
            result.inventory["java_processes"].append({
                "name": name, "pid": proc.get("pid"),
                "cmdline": cmdline[:500],
            })
            for sig in db.match_jvm_flags(cmdline):
                result.add(Finding(
                    category="jvm",
                    name=sig["name"],
                    weight=int(sig["weight"]),
                    path=f"PID {proc.get('pid')} ({name})",
                    evidence=f"{sig.get('note', '')} Командная строка Java содержит {sig['flag']}",
                ))


def scan_artifact_dir(folder: str | Path, kind: str, db: SignatureDB,
                      result: ScanResult) -> None:
    """Prefetch/Recent: только имена файлов (следы запуска, в т.ч. удалённого).

    kind: 'prefetch' | 'recent'. Для Prefetch имя вида LOADER.EXE-1A2B.pf
    обрезается до имени программы.
    """
    folder = Path(folder)
    if not folder.is_dir():
        return
    result.scanned_paths.append(str(folder))
    try:
        entries = sorted(folder.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        result.errors.append(f"Недоступна папка {kind}: {folder} ({exc})")
        return

    if not entries:
        result.notes.append(
            f"Папка {kind} пуста ({folder}). Если система давно работает — "
            "возможный признак чистки перед проверкой (не доказательство)."
        )
        return

    for entry in entries[:2000]:
        display_name = entry.name
        match_name = entry.name
        if kind == "prefetch" and entry.suffix.lower() == ".pf":
            match_name = entry.name.rsplit("-", 1)[0]
        result.inventory["artifact_files"].append({
            "kind": kind, "name": display_name, "modified": iso_mtime(entry),
        })
        for sig in db.match_file(match_name) + db.match_process(match_name):
            # След запуска — чуть легче живого файла, но дата в evidence.
            result.add(Finding(
                category="artifact",
                name=f"{sig['name']} (след запуска)",
                weight=max(5, int(round(int(sig["weight"]) * 0.8))),
                path=str(entry),
                evidence=f"Найдено в {kind}: {display_name}. Дата изменения: {iso_mtime(entry)}",
                modified=iso_mtime(entry),
            ))


def default_locations() -> dict[str, list[Path]]:
    """Стандартные места проверки по ОС (существующие отсекаются вызывающим)."""
    home = Path.home()
    locs: dict[str, list[Path]] = {
        "minecraft": [],
        "generic": [home / "Downloads", home / "Desktop"],
        "prefetch": [],
        "recent": [],
    }
    appdata = os.environ.get("APPDATA")
    if sys.platform.startswith("win"):
        roaming = Path(appdata) if appdata else home / "AppData" / "Roaming"
        locs["minecraft"] += [roaming / ".minecraft", roaming / "RustMe", roaming / "rustme"]
        locs["recent"] = [roaming / "Microsoft" / "Windows" / "Recent"]
        locs["prefetch"] = [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"]
    else:
        locs["minecraft"] = [home / ".minecraft"]
    return locs
