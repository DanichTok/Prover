from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import ScanResult
from .report import build_report
from .scanners import (
    collect_alt_accounts,
    collect_services,
    collect_usb_devices,
    default_locations,
    scan_artifact_dir,
    scan_deep_tree,
    scan_launcher_dir,
    scan_minecraft_dir,
    scan_processes,
    scan_scripts,
    scan_tree,
)
from .signatures import SignatureDB

ProgressCallback = Callable[[str], None]


@dataclass
class ScanRequest:
    """Параметры одной проверки. Используется и CLI, и GUI."""

    player: str = ""
    roots: list[str] = field(default_factory=list)  # обычные папки (--root)
    minecraft_dirs: list[str] = field(default_factory=list)  # папки .minecraft
    launcher_dirs: list[str] = field(default_factory=list)  # папки RustMeLauncher
    prefetch_dir: str = ""
    recent_dir: str = ""
    use_defaults: bool = True
    include_processes: bool = True
    include_artifacts: bool = True
    include_extra: bool = False  # службы/USB/аккаунты/скрипты (GUI-разделы)
    deep: bool = False  # глубокая проверка по магическим байтам
    deep_root: str = ""
    elevated: bool | None = None  # запуск с правами администратора (для отчёта)
    max_files: int = 5000
    max_hash_mb: int = 200


def run_scan(
    request: ScanRequest,
    db: SignatureDB | None = None,
    progress: ProgressCallback | None = None,
) -> tuple[dict, ScanResult]:
    """Выполняет проверку и возвращает (report_dict, result)."""
    if db is None:
        db = SignatureDB.default()

    def stage(msg: str) -> None:
        if progress is not None:
            progress(msg)

    result = ScanResult()
    seen: set[str] = set()
    seen_launcher: set[str] = set()

    def scan_mc(path: str | Path) -> None:
        key = str(Path(path))
        if key in seen:
            return
        seen.add(key)
        scan_minecraft_dir(path, db, result, request.max_files,
                           request.max_hash_mb, progress_callback=progress)

    def scan_root(path: str | Path) -> None:
        key = str(Path(path))
        if key in seen:
            return
        seen.add(key)
        scan_tree(path, db, result, request.max_files,
                  request.max_hash_mb, progress_callback=progress)

    def scan_launcher(path: str | Path) -> None:
        key = str(Path(path))
        if key in seen_launcher:
            return
        seen_launcher.add(key)
        scan_launcher_dir(path, db, result, request.max_files,
                          request.max_hash_mb, progress_callback=progress)

    locs = default_locations()

    if request.use_defaults:
        stage("Стандартные папки Minecraft...")
        for mc in locs["minecraft"]:
            if mc.is_dir():
                scan_mc(mc)

        launcher_candidates = [p for p in locs.get("launcher", []) if p.is_dir()]
        if launcher_candidates:
            stage("Папка лаунчера RustMe...")
            for launcher in launcher_candidates:
                scan_launcher(launcher)

        stage("Downloads и Desktop...")
        for generic in locs["generic"]:
            if generic.is_dir():
                scan_root(generic)

        if request.include_artifacts:
            stage("Следы запуска (Prefetch/Recent)...")
            prefetch_folders = (
                [Path(request.prefetch_dir)] if request.prefetch_dir else locs["prefetch"]
            )
            for folder in prefetch_folders:
                scan_artifact_dir(folder, "prefetch", db, result)
            recent_folders = (
                [Path(request.recent_dir)] if request.recent_dir else locs["recent"]
            )
            for folder in recent_folders:
                scan_artifact_dir(folder, "recent", db, result)
    elif request.include_artifacts:
        if request.prefetch_dir:
            stage("Следы запуска (Prefetch)...")
            scan_artifact_dir(request.prefetch_dir, "prefetch", db, result)
        if request.recent_dir:
            stage("Следы запуска (Recent)...")
            scan_artifact_dir(request.recent_dir, "recent", db, result)

    if request.minecraft_dirs:
        stage("Указанные папки Minecraft...")
        for mc in request.minecraft_dirs:
            scan_mc(mc)
    if request.roots:
        stage("Указанные папки...")
        for root in request.roots:
            scan_root(root)
    if request.launcher_dirs:
        stage("Указанные папки лаунчера RustMe...")
        for launcher in request.launcher_dirs:
            scan_launcher(launcher)

    if request.deep and request.deep_root:
        stage("Глубокая проверка (переименованные файлы)...")
        scan_deep_tree(request.deep_root, db, result,
                       max_files=max(request.max_files, 60000),
                       max_hash_mb=request.max_hash_mb,
                       progress_callback=progress)

    if request.include_processes:
        stage("Проверка запущенных процессов...")
        scan_processes(db, result)

    if request.include_extra:
        stage("Службы Windows и USB...")
        collect_services(db, result)
        collect_usb_devices(db, result)
        mc_for_accounts = list(request.minecraft_dirs)
        mc_for_accounts += [str(p) for p in result.inventory.get("launcher_mc_dirs", [])]
        if request.use_defaults:
            mc_for_accounts += [str(p) for p in locs["minecraft"] if p.is_dir()]
        collect_alt_accounts(mc_for_accounts, result)
        stage("Скрипты и макросы...")
        script_roots = [Path.home() / "Downloads", Path.home() / "Desktop",
                        Path.home() / "Documents"]
        scan_scripts([str(p) for p in script_roots if p.is_dir()], db, result)

    stage("Формирование отчёта...")
    report = build_report(request.player, result, db.version, elevated=request.elevated)
    return report, result
