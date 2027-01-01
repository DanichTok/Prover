"""Сборка релизного ZIP-архива Prover Check (кроссплатформенно).

Использование:  python packaging/build_release.py [--out-dir dist-release]

Создаёт в out-dir:
  ProverCheck-v<version>.zip        — программа + сигнатуры + доки
  ProverCheck-v<version>.zip.sha256 — контрольная сумма архива

ZIP запускается на Windows так же, как исходники: нужен Python 3.11+,
запуск — gui_app.py. Для одиночного .exe см. build_windows.ps1.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

INCLUDE_DIRS = ["prover_check", "signatures", "docs", "tests", "packaging"]
INCLUDE_FILES = ["gui_app.py", "README.md", "PLAN.md", ".gitignore"]


def read_version() -> str:
    text = (ROOT / "prover_check" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if not match:
        raise RuntimeError("Не нашёл __version__ в prover_check/__init__.py")
    return match.group(1)


def build_release(out_dir: str | Path) -> tuple[Path, Path]:
    version = read_version()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"ProverCheck-v{version}.zip"
    if zip_path.exists():
        zip_path.unlink()

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in INCLUDE_FILES:
            path = ROOT / name
            if path.is_file():
                zf.write(path, arcname=f"ProverCheck/{name}")
        for dirname in INCLUDE_DIRS:
            base = ROOT / dirname
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file():
                    continue
                if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
                    continue
                zf.write(path, arcname=f"ProverCheck/{path.relative_to(ROOT)}")

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums_path = out_dir / f"{zip_path.name}.sha256"
    sums_path.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    return zip_path, sums_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Собрать релизный ZIP Prover Check")
    parser.add_argument("--out-dir", default="dist-release")
    args = parser.parse_args()
    zip_path, sums_path = build_release(args.out_dir)
    print(f"OK: {zip_path} ({zip_path.stat().st_size} байт)")
    print(f"OK: {sums_path}")
    print(sums_path.read_text(encoding="utf-8").strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
