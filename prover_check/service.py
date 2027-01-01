from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import ScanResult
from .report import build_report
from .scanners import (
    default_locations,
    scan_artifact_dir,
    scan_minecraft_dir,
    scan_processes,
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
    prefetch_dir: str = ""
    recent_dir: str = ""
    use_defaults: bool = True
    include_processes: bool = True
    include_artifacts: bool = True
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

    locs = default_locations()

    if request.use_defaults:
        stage("Стандартные папки Minecraft...")
        for mc in locs["minecraft"]:
            if mc.is_dir():
                scan_mc(mc)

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

    if request.include_processes:
        stage("Проверка запущенных процессов...")
        scan_processes(db, result)

    stage("Формирование отчёта...")
    report = build_report(request.player, result, db.version)
    return report, result
