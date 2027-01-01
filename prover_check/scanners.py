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
              record_inventory: bool = False, progress_callback=None,
              skip_dirs=None, exclude_dirs=None) -> None:
    """Рекурсивно сканирует папку на подозрительные файлы."""
    root = Path(root)
    if not root.is_dir():
        result.errors.append(f"Папка не найдена или недоступна: {root}")
        return
    result.scanned_paths.append(str(root))
    seen_folders: set[str] = set()
    count = 0
    effective_skip = set(skip_dirs) if skip_dirs is not None else SKIP_DIRS
    exclude = {str(Path(p)) for p in exclude_dirs} if exclude_dirs else set()
    if str(root) in exclude:
        return  # весь корень уже сканируется специализированным проходом

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in effective_skip]
        current = Path(dirpath)
        if str(current) in exclude:
            dirnames[:] = []
            continue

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
            if progress_callback is not None and count % 25 == 0:
                progress_callback(f"Сканирование файлов: проверено {count} ({fname})...")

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
            matched_file_sigs = db.match_file(fname, str(path))
            for sig in matched_file_sigs:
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
                has_loader_pattern = any(
                    s.get("name") == "Loader.exe" for s in matched_file_sigs)
                siblings = {p.name.lower() for p in current.iterdir() if p.is_file()}
                dlls = [s for s in siblings if s.endswith(".dll")]
                # Паттерн "*loader.exe" уже дал находку; отдельно добавляем только
                # усиление за пару Loader+DLL, чтобы не двоить generic-сигнал.
                if dlls or not has_loader_pattern:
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


def parse_ps_process_csv(text: str) -> list[dict]:
    """CSV от `Get-CimInstance Win32_Process | ConvertTo-Csv` -> [{name,pid,exe,cmdline}]."""
    out = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        if not row or not row.get("Name"):
            continue
        out.append({
            "name": row.get("Name") or "",
            "exe": row.get("ExecutablePath") or "",
            "cmdline": (row.get("CommandLine") or "")[:1000],
            "pid": row.get("ProcessId") or "",
        })
    return out


def _list_processes_fallback() -> list[dict]:
    out = []
    if sys.platform.startswith("win"):
        # Полный вариант без psutil: PowerShell отдаёт exe и командную строку —
        # именно по ней видны -javaagent/-noverify у Java и лишние экземпляры игры.
        try:
            raw = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Get-CimInstance Win32_Process | "
                 "Select-Object Name,ProcessId,ExecutablePath,CommandLine | "
                 "ConvertTo-Csv -NoProfile"],
                capture_output=True, text=True, timeout=45, check=False,
            ).stdout
            out = parse_ps_process_csv(raw or "")
        except (OSError, subprocess.SubprocessError):
            out = []
        if not out:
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
        "launcher": [],
        "generic": [home / "Downloads", home / "Desktop"],
        "prefetch": [],
        "recent": [],
    }
    appdata = os.environ.get("APPDATA")
    if sys.platform.startswith("win"):
        roaming = Path(appdata) if appdata else home / "AppData" / "Roaming"
        localappdata = os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local")
        locs["minecraft"] += [roaming / ".minecraft", roaming / "RustMe", roaming / "rustme"]
        # Официальный путь лаунчера RustMe:
        #   %LOCALAPPDATA%\RustMeLauncher\current
        # (если current нет — берём родительскую папку целиком)
        current = localappdata / "RustMeLauncher" / "current"
        if current.is_dir():
            locs["launcher"] = [current]
        else:
            locs["launcher"] = [
                localappdata / "RustMeLauncher",
                roaming / "RustMeLauncher",
                localappdata / "RustMe",
            ]
        locs["recent"] = [roaming / "Microsoft" / "Windows" / "Recent"]
        locs["prefetch"] = [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"]
    else:
        locs["minecraft"] = [home / ".minecraft"]
        locs["launcher"] = [home / ".RustMeLauncher", home / "RustMeLauncher"]
    return locs


# ---------------------------------------------------------------------------
# Глубокая проверка и дополнительные коллекторы (GUI-разделы).
# ---------------------------------------------------------------------------

import re as _re

DEEP_SKIP_TOP_DIRS = {
    "Windows", "Program Files", "Program Files (x86)", "ProgramData",
    "Recovery", "System Volume Information", "$Recycle.Bin",
    "Documents and Settings",
}

SCRIPT_EXTS = {".ahk", ".vbs", ".js", ".py", ".ps1", ".bat", ".cmd", ".macro"}
SCRIPT_KEYWORDS = (
    "macro", "autoclick", "auto_click", "autoclicker", "recoil",
    "clicker", "ahk", "ghub", "logitech", "razer", "bloody",
)

SERVICE_SUSPICIOUS_KEYWORDS = (
    "spoofer", "injector", "cheat", "meriada", "akcel", "aethelis",
    "nemezida", "blasted", "hwid", "shaiba",
)


def scan_deep_tree(root, db: SignatureDB, result: ScanResult,
                   max_files: int = 60000, max_hash_mb: int = 200,
                   progress_callback=None) -> None:
    """Глубокий поиск переименованных файлов по магическим байтам.

    Обычный скан смотрит только по расширениям. Здесь любой файл
    (до лимита) проверяется по первым байтам: ZIP (PK) — это JAR/ZIP
    под чужим именем, MZ — исполняемый файл под чужим именем.
    """
    root = Path(root)
    if not root.is_dir():
        result.errors.append(f"Папка глубокой проверки не найдена: {root}")
        return
    result.scanned_paths.append(str(root) + " [deep]")
    count = 0
    candidates = 0

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        if current == root:
            dirnames[:] = [d for d in dirnames
                           if d not in SKIP_DIRS and d not in DEEP_SKIP_TOP_DIRS]
        else:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fname in filenames:
            count += 1
            if count > max_files:
                result.notes.append(
                    f"Глубокая проверка: достигнут лимит {max_files} файлов в {root}")
                result.inventory["deep_candidates"] = candidates
                return
            if progress_callback is not None and count % 1000 == 0:
                progress_callback(f"Глубокая проверка: просмотрено {count} файлов...")

            path = current / fname
            ext = path.suffix.lower()
            if ext in SUSPICIOUS_EXTS:
                continue  # их уже покрывает обычный скан
            try:
                if path.stat().st_size < 4:
                    continue
                with open(path, "rb") as fh:
                    magic = fh.read(4)
            except OSError:
                continue

            is_zip = magic[:2] == b"PK"
            is_pe = magic[:2] == b"MZ"
            if not is_zip and not is_pe:
                continue
            candidates += 1
            sha, _within = sha256_file(path, max_hash_mb)

            if is_zip:
                _check_jar_entries(path, db, result, sha)
                for sig in db.match_file(fname, str(path)):
                    result.add(Finding(
                        category="jar", name=sig["name"], weight=int(sig["weight"]),
                        path=str(path),
                        evidence="Переименованный JAR/ZIP (сигнатура PK), старое имя: " + sig.get("note", ""),
                        sha256=sha, modified=iso_mtime(path)))
            else:  # MZ: переименованный exe/dll
                hit = db.match_hash(sha) if sha else None
                if hit:
                    result.add(Finding(
                        category="hash", name=hit.get("name", "Известный чит по хэшу"),
                        weight=int(hit.get("weight", 95)), path=str(path),
                        evidence=hit.get("note", "SHA-256 совпал с базой сигнатур"),
                        sha256=sha, modified=iso_mtime(path)))
                else:
                    for sig in db.match_file(fname, str(path)):
                        result.add(Finding(
                            category="file", name=sig["name"], weight=int(sig["weight"]),
                            path=str(path),
                            evidence="Переименованный исполняемый файл (MZ): " + sig.get("note", ""),
                            sha256=sha, modified=iso_mtime(path)))
                    result.add(Finding(
                        category="deep", name="Переименованный исполняемый файл (MZ)",
                        weight=30, path=str(path),
                        evidence="Файл с чужим расширением начинается с MZ — исполняемый файл под другим именем",
                        sha256=sha, modified=iso_mtime(path)))
    result.inventory["deep_candidates"] = candidates
    result.notes.append(f"Глубокая проверка {root}: кандидатов по магическим байтам — {candidates}")


def parse_sc_query(text: str) -> list[dict]:
    """Парсит вывод `sc query` в список {name, display, state}."""
    entries: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("SERVICE_NAME:"):
            if current and "state" in current:
                entries.append(current)
            current = {"name": stripped.split(":", 1)[1].strip(), "display": "", "state": ""}
        elif current is not None and stripped.startswith("DISPLAY_NAME:"):
            current["display"] = stripped.split(":", 1)[1].strip()
        elif current is not None and stripped.startswith("STATE"):
            parts = stripped.split()
            current["state"] = parts[-1] if parts else ""
    if current and "state" in current:
        entries.append(current)
    return [e for e in entries if e.get("name")]


def collect_services(db: SignatureDB, result: ScanResult) -> None:
    """Службы и драйверы Windows; в находки — только подозрительные по именам."""
    if not sys.platform.startswith("win"):
        result.notes.append("Службы Windows: доступно только на Windows (пропущено).")
        return
    suspicious: list[dict] = []
    total = 0
    for kind in ("service", "driver"):
        try:
            proc = subprocess.run(
                ["sc", "query", "type=", kind, "state=", "all"],
                capture_output=True, timeout=60, check=False,
            )
            text = proc.stdout.decode("cp866", errors="ignore") if proc.stdout else ""
        except (OSError, subprocess.SubprocessError) as exc:
            result.errors.append(f"sc query ({kind}): {exc}")
            continue
        entries = parse_sc_query(text)
        total += len(entries)
        for entry in entries:
            haystack = (entry["name"] + " " + entry.get("display", "")).lower()
            if any(k in haystack for k in SERVICE_SUSPICIOUS_KEYWORDS):
                entry = dict(entry, kind=kind)
                suspicious.append(entry)
                result.add(Finding(
                    category="service",
                    name=f"Подозрительная служба/драйвер: {entry['name']}",
                    weight=40, path=entry.get("display", ""),
                    evidence=f"{kind}, состояние: {entry.get('state', '')}"))
    result.inventory["services_count"] = total
    result.inventory["services"] = suspicious
    result.notes.append(f"Служб и драйверов проверено: {total}, подозрительных: {len(suspicious)}")


def parse_usbstor_names(names: list[str]) -> list[dict]:
    """Имена ключей USBSTOR -> {vid, pid, serial, raw}."""
    devices = []
    for raw in names:
        parts = raw.split("\\")
        head = parts[0] if parts else raw
        serial = parts[1] if len(parts) > 1 else ""
        match = _re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", head)
        devices.append({
            "vid": match.group(1) if match else "",
            "pid": match.group(2) if match else "",
            "serial": serial,
            "raw": raw,
        })
    return devices


def collect_usb_devices(db: SignatureDB, result: ScanResult) -> None:
    """История USB-устройств из реестра (Windows). Только инвентарь + явные ключевые слова."""
    if not sys.platform.startswith("win"):
        result.notes.append("USB Detective: история устройств доступна только на Windows (пропущено).")
        return
    try:
        import winreg  # type: ignore
    except Exception as exc:  # pragma: no cover
        result.errors.append(f"winreg недоступен: {exc}")
        return
    names: list[str] = []
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
            0, winreg.KEY_READ,
        )
        index = 0
        while True:
            try:
                names.append(winreg.EnumKey(key, index))
            except OSError:
                break
            index += 1
        winreg.CloseKey(key)
    except OSError as exc:
        result.errors.append(f"USBSTOR недоступен: {exc}")
        return
    devices = parse_usbstor_names(names)
    result.inventory["usb_devices"] = devices
    for dev in devices:
        haystack = dev["raw"].lower()
        if any(k in haystack for k in ("spoofer", "injector", "cheat", "loader")):
            result.add(Finding(
                category="usb", name="Подозрительное USB-устройство",
                weight=35, path=dev["raw"],
                evidence=f"VID_{dev['vid']} PID_{dev['pid']} serial={dev['serial']}"))


def collect_alt_accounts(mc_dirs, result: ScanResult) -> None:
    """Имена профилей из launcher_profiles.json (инвентарь для стаффа, без скоринга)."""
    seen: set[tuple[str, str]] = set()
    for mc in mc_dirs:
        profile = Path(mc) / "launcher_profiles.json"
        if not profile.is_file():
            continue
        try:
            data = json.loads(profile.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        profiles = data.get("profiles", {}) if isinstance(data, dict) else {}
        names: list[str] = []
        if isinstance(profiles, dict):
            names = list(profiles.keys())
        elif isinstance(profiles, list):
            names = [str(p.get("name", "")) for p in profiles if isinstance(p, dict)]
        for name in names:
            if not name:
                continue
            key = (name, str(profile))
            if key in seen:
                continue
            seen.add(key)
            result.inventory["alt_accounts"].append(
                {"account": name, "source": str(profile)})


def scan_scripts(roots, db: SignatureDB, result: ScanResult,
                 max_files: int = 5000) -> None:
    """Скрипты и макросы в Downloads/Desktop/Documents: только контекст-находки."""
    count = 0
    for root in roots:
        root = Path(root)
        if not root.is_dir():
            continue
        result.scanned_paths.append(str(root) + " [scripts]")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fname in filenames:
                count += 1
                if count > max_files:
                    return
                path = Path(dirpath) / fname
                ext = path.suffix.lower()
                if ext not in SCRIPT_EXTS:
                    continue
                low = fname.lower()
                has_keyword = any(k in low for k in SCRIPT_KEYWORDS)
                entry = {"name": fname, "path": str(path), "modified": iso_mtime(path),
                         "keyword": has_keyword}
                result.inventory["scripts"].append(entry)
                if has_keyword or ext == ".ahk":
                    weight = 40 if has_keyword else 30
                    result.add(Finding(
                        category="script", name="Скрипт / макрос",
                        weight=weight, path=str(path),
                        evidence=("Имя содержит макрос-контекст" if has_keyword
                                  else "AutoHotkey-скрипт (.ahk) — инструмент макросов"),
                        modified=iso_mtime(path)))


# ---------------------------------------------------------------------------
# Папка лаунчера RustMe (%LOCALAPPDATA%\RustMeLauncher\current):
# рекурсивно находим клиентские папки любой вложенности и сканируем всё.
# ---------------------------------------------------------------------------

LAUNCHER_SKIP_DIRS = SKIP_DIRS | {
    "runtime", "jre", "jdk", "java", "libraries", "assets", "node_modules",
}


def _depth_below(root: Path, current: Path) -> int:
    try:
        return len(current.relative_to(root).parts)
    except ValueError:
        return 999


def discover_mc_dirs(root, max_depth: int = 6) -> list[Path]:
    """Находит папки, похожие на клиент Minecraft, внутри произвольного дерева.

    Признаки: подпапки mods/versions/resourcepacks, launcher_profiles.json
    или options.txt. Найденную клиентскую папку целиком не обходим глубже —
    её содержимое разбирает scan_minecraft_dir.
    """
    root = Path(root)
    found: list[Path] = []
    if not root.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = _depth_below(root, current)
        if depth > max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in LAUNCHER_SKIP_DIRS]
        interesting = bool(set(dirnames) & {"mods", "versions", "resourcepacks"}) \
            or "launcher_profiles.json" in filenames \
            or "options.txt" in filenames
        if interesting:
            found.append(current)
            dirnames[:] = []  # внутрь клиентской папки не спускаемся
    return found


def scan_launcher_dir(root, db: SignatureDB, result: ScanResult,
                      max_files: int = 5000, max_hash_mb: int = 200,
                      progress_callback=None) -> None:
    """Сканирует папку лаунчера RustMe любой структуры.

    1) Снимает «карту» папки (структуру до глубины 3) в инвентарь —
       стафф видит реальное содержимое, даже если раскладка нестандартная.
    2) Рекурсивно находит клиентские папки и скануирует их как .minecraft.
    3) Остальное дерево (exe/dll/jar/zip вне клиентских папок) — обычным
       проходом, с пропуском runtime/libraries/assets (официальные файлы).
    """
    root = Path(root)
    if not root.is_dir():
        result.errors.append(f"Папка лаунчера не найдена: {root}")
        return
    result.scanned_paths.append(str(root) + " [launcher]")

    # 1) Карта структуры (глубина <= 3, без спуска в тяжёлые служебные папки)
    structure: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = _depth_below(root, current)
        if depth > 3:
            dirnames[:] = []
            continue
        keep = []
        for d in dirnames:
            entry_path = current / d
            structure.append({
                "name": str(entry_path.relative_to(root)),
                "is_dir": True,
                "size": 0,
                "modified": iso_mtime(entry_path),
            })
            if d not in LAUNCHER_SKIP_DIRS:
                keep.append(d)
        dirnames[:] = keep
        if depth < 3:
            for fname in filenames[:200]:
                fpath = current / fname
                try:
                    size = fpath.stat().st_size
                except OSError:
                    size = 0
                structure.append({
                    "name": str(fpath.relative_to(root)),
                    "is_dir": False,
                    "size": size,
                    "modified": iso_mtime(fpath),
                })
        if len(structure) > 600:
            break
    result.inventory["launcher_structure"].extend(structure)
    result.notes.append(f"Лаунчер {root}: карта папки — {len(structure)} записей (глубина до 3)")

    # 2) Клиентские папки внутри
    mc_dirs = discover_mc_dirs(root)
    for mc in mc_dirs:
        result.inventory["launcher_mc_dirs"].append(str(mc))
        scan_minecraft_dir(mc, db, result, max_files=max_files,
                           max_hash_mb=max_hash_mb,
                           progress_callback=progress_callback)
    result.notes.append(f"Лаунчер {root}: найдено клиентских папок — {len(mc_dirs)}")

    # 3) Прочие подозрительные файлы дерева (кроме уже разобранных клиентов)
    scan_tree(root, db, result, max_files=max_files, max_hash_mb=max_hash_mb,
              progress_callback=progress_callback,
              skip_dirs=LAUNCHER_SKIP_DIRS,
              exclude_dirs={str(p) for p in mc_dirs})
