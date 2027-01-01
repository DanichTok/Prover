from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .models import ScanResult
from .report import build_report, print_console, write_html, write_json
from .scanners import (
    default_locations,
    scan_artifact_dir,
    scan_minecraft_dir,
    scan_processes,
    scan_tree,
)
from .signatures import SignatureDB

SCOPE_TEXT = """Prover Check выполнит локальную проверку этого ПК:
  - папки Minecraft/лаунчера (моды, версии, JVM-аргументы, ресурспаки)
  - папки Downloads и Desktop (только исполняемые файлы и архивы)
  - запущенные процессы, Prefetch и Recent при доступности
Пароли, куки, история браузера и личные документы НЕ собираются.
Отчёт останется локальным файлом (JSON/HTML).
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="prover-check",
        description="Добровольная проверка ПК игрока на читы RASTMI/RustMe (скриншар).",
    )
    p.add_argument("--player", default="", help="Ник проверяемого игрока")
    p.add_argument("--out", default="prover-report.json", help="Путь JSON-отчёта")
    p.add_argument("--html", default="prover-report.html", help="Путь HTML-отчёта")
    p.add_argument("--signatures", default="", help="Путь к signatures.json")
    p.add_argument("--root", action="append", default=[],
                   help="Дополнительная папка для сканирования (можно несколько раз)")
    p.add_argument("--minecraft-dir", action="append", default=[],
                   help="Папка .minecraft вручную (можно несколько раз)")
    p.add_argument("--prefetch-dir", default="", help="Папка Prefetch вручную (Windows)")
    p.add_argument("--recent-dir", default="", help="Папка Recent вручную (Windows)")
    p.add_argument("--no-defaults", action="store_true",
                   help="Не сканировать стандартные места, только указанные вручную")
    p.add_argument("--no-processes", action="store_true", help="Пропустить проверку процессов")
    p.add_argument("--max-files", type=int, default=5000)
    p.add_argument("--max-hash-mb", type=int, default=200)
    p.add_argument("--consent", action="store_true",
                   help="Подтвердить добровольное согласие игрока (неинтерактивно)")
    return p


def _confirm_consent(args: argparse.Namespace) -> bool:
    print(SCOPE_TEXT)
    if args.consent:
        print("Согласие подтверждено флагом --consent.")
        return True
    if not sys.stdin.isatty():
        print("Ошибка: нужен флаг --consent или интерактивный терминал.", file=sys.stderr)
        return False
    answer = input("Игрок добровольно согласен на проверку? Введите ДА для продолжения: ").strip()
    return answer.upper() == "ДА"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not _confirm_consent(args):
        print("Проверка отменена: нет подтверждения согласия игрока.")
        return 2

    try:
        db = SignatureDB.load(args.signatures) if args.signatures else SignatureDB.default()
    except (OSError, ValueError) as exc:
        print(f"Ошибка загрузки сигнатур: {exc}", file=sys.stderr)
        return 2

    result = ScanResult()

    if not args.no_defaults:
        locs = default_locations()
        seen: set[str] = set()
        for mc in locs["minecraft"]:
            if mc.is_dir() and str(mc) not in seen:
                seen.add(str(mc))
                scan_minecraft_dir(mc, db, result, args.max_files, args.max_hash_mb)
        for generic in locs["generic"]:
            if generic.is_dir() and str(generic) not in seen:
                seen.add(str(generic))
                scan_tree(generic, db, result, args.max_files, args.max_hash_mb)
        for folder in args.prefetch_dir and [Path(args.prefetch_dir)] or locs["prefetch"]:
            scan_artifact_dir(folder, "prefetch", db, result)
        for folder in args.recent_dir and [Path(args.recent_dir)] or locs["recent"]:
            scan_artifact_dir(folder, "recent", db, result)

    for mc in args.minecraft_dir:
        scan_minecraft_dir(mc, db, result, args.max_files, args.max_hash_mb)
    for root in args.root:
        scan_tree(root, db, result, args.max_files, args.max_hash_mb)

    if args.prefetch_dir and not args.no_defaults:
        pass  # уже обработан выше через locs override-логику
    elif args.prefetch_dir:
        scan_artifact_dir(args.prefetch_dir, "prefetch", db, result)
    if args.recent_dir and not args.no_defaults:
        pass
    elif args.recent_dir:
        scan_artifact_dir(args.recent_dir, "recent", db, result)

    if not args.no_processes:
        scan_processes(db, result)

    report = build_report(args.player, result, db.version)
    write_json(report, args.out)
    write_html(report, args.html)
    print_console(report)
    print(f"\nОтчёты сохранены: {args.out} , {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
