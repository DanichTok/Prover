from __future__ import annotations

import argparse
import sys

from .report import print_console, write_html, write_json
from .service import ScanRequest, run_scan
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
    p.add_argument("--gui", action="store_true",
                   help="Запустить графический интерфейс вместо консольного режима")
    p.add_argument("--player", default="", help="Ник проверяемого игрока")
    p.add_argument("--out", default="prover-report.json", help="Путь JSON-отчёта")
    p.add_argument("--html", default="prover-report.html", help="Путь HTML-отчёта")
    p.add_argument("--signatures", default="", help="Путь к signatures.json")
    p.add_argument("--root", action="append", default=[],
                   help="Дополнительная папка для сканирования (можно несколько раз)")
    p.add_argument("--minecraft-dir", action="append", default=[],
                   help="Папка .minecraft вручную (можно несколько раз)")
    p.add_argument("--launcher-dir", action="append", default=[],
                   help="Папка лаунчера RustMe вручную, напр. %LOCALAPPDATA%\\RustMeLauncher\\current (можно несколько раз)")
    p.add_argument("--prefetch-dir", default="", help="Папка Prefetch вручную (Windows)")
    p.add_argument("--recent-dir", default="", help="Папка Recent вручную (Windows)")
    p.add_argument("--no-defaults", action="store_true",
                   help="Не сканировать стандартные места, только указанные вручную")
    p.add_argument("--no-processes", action="store_true", help="Пропустить проверку процессов")
    p.add_argument("--max-files", type=int, default=5000)
    p.add_argument("--max-hash-mb", type=int, default=200)
    p.add_argument("--consent", action="store_true",
                   help="Подтвердить добровольное согласие игрока (неинтерактивно)")
    p.add_argument("--elevated-relaunch", action="store_true", help=argparse.SUPPRESS)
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

    if args.gui:
        # Ленивый импорт: GUI нужен не всем (серверы, тесты без дисплея).
        from .gui import main as gui_main

        return gui_main()

    if not _confirm_consent(args):
        print("Проверка отменена: нет подтверждения согласия игрока.")
        return 2

    try:
        db = SignatureDB.load(args.signatures) if args.signatures else SignatureDB.default()
    except (OSError, ValueError) as exc:
        print(f"Ошибка загрузки сигнатур: {exc}", file=sys.stderr)
        return 2

    request = ScanRequest(
        player=args.player,
        roots=args.root,
        minecraft_dirs=args.minecraft_dir,
        launcher_dirs=args.launcher_dir,
        prefetch_dir=args.prefetch_dir,
        recent_dir=args.recent_dir,
        use_defaults=not args.no_defaults,
        include_processes=not args.no_processes,
        include_artifacts=True,
        max_files=args.max_files,
        max_hash_mb=args.max_hash_mb,
    )
    report, _result = run_scan(request, db=db, progress=lambda msg: print(f"... {msg}"))

    write_json(report, args.out)
    write_html(report, args.html)
    print_console(report)
    print(f"\nОтчёты сохранены: {args.out} , {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
