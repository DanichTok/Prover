"""Точка входа GUI для запуска из распакованного релиза и для PyInstaller.

Запуск из исходников:  python gui_app.py
Сборка .exe на Windows: packaging/build_windows.ps1
"""

from prover_check.gui import main

if __name__ == "__main__":
    raise SystemExit(main())
