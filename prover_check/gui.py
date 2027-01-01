"""Prover AC — тёмный GUI проверки ПК (стиль скриншар-тулов).

Запуск:  python gui_app.py   /   python -m prover_check.gui   /   python -m prover_check --gui

Согласие игрока: отдельной галочки нет — при запуске на Windows программа
сама запрашивает права администратора (UAC). Нажал «Да» — проверка идёт
с полным доступом (Prefetch, процессы, службы), «Нет» — программа закрывается.
Этот момент пишется в отчёт (поле elevated + время запуска).

Модуль безопасно импортируется без tkinter/дисплея (для тестов и CLI).
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import traceback
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:  # tkinter может отсутствовать в минимальных сборках Python
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except Exception:  # pragma: no cover - зависит от окружения
    tk = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]

from . import __version__
from .models import ScanResult
from .report import build_report, write_html, write_json, write_text
from .scanners import (
    collect_alt_accounts,
    collect_services,
    collect_usb_devices,
    default_locations,
    scan_artifact_dir,
    scan_scripts,
)
from .service import ScanRequest, run_scan
from .signatures import SignatureDB

COLORS = {
    "bg": "#0a101d",
    "sidebar": "#0d1421",
    "card": "#141e2e",
    "card2": "#182336",
    "border": "#22304a",
    "text": "#e6edf7",
    "muted": "#8ea2bc",
    "accent": "#e8eef7",
    "accent_text": "#0b1220",
    "green": "#2ecc71",
    "orange": "#f39c12",
    "red": "#e74c3c",
}

LEVEL_COLORS = {
    "КРИТ": "#ff6b5e",
    "ВЫСОКИЙ": "#f5a65b",
    "СРЕДНИЙ": "#f1c40f",
    "НИЗКИЙ": "#aebfd6",
    "ИНФО": "#7f93ad",
}

SECTIONS = [
    ("scanner", "🔍  СКАНЕР ЧИТОВ", "Глубокая проверка ПК на читы RASTMI",
     "Моды, переименованные jar, DLL-инжекты в лаунчер, спуферы и следы запуска", "▶  СКАНЕР"),
    ("launcher", "🚀  ЛАУНЧЕР RASTMI", "Лаунчер, профили и JVM",
     "launcher_profiles, JVM-аргументы (-noverify/-javaagent), версии, ресурспаки, моды", "СКАНИРОВАТЬ"),
    ("processes", "🧩  ПРОЦЕССЫ / ИНЖЕКТЫ", "Процессы и инжекты",
     "Java-процессы и их командные строки, инжекторы, лоадеры, спуферы", "ОБНОВИТЬ"),
    ("traces", "🧹  СЛЕДЫ УДАЛЕНИЯ", "Следы запуска и удалённых файлов",
     "Prefetch и Recent с датами: что запускалось, даже если файл уже удалён (правило 30 дней)", "СКАНИРОВАТЬ"),
    ("usb", "🔌  USB DETECTIVE", "USB Detective",
     "История USB-устройств Windows: с чего могли запускаться читы и спуферы", "ПРОВЕРИТЬ USB"),
    ("services", "⚙️  СЛУЖБЫ WINDOWS", "Службы и драйверы",
     "Службы и драйверы системы; подсвечиваются те, что похожи на спуферы/инжекторы", "ПРОВЕРИТЬ СЛУЖБЫ"),
    ("scripts", "📜  СКРИПТЫ / МАКРОСЫ", "Скрипты и макросы",
     ".ahk, автокликеры и макрос-утилиты в Downloads/Desktop/Documents (контекст, не автобан)", "ИСКАТЬ СКРИПТЫ"),
    ("accounts", "👥  АЛЬТ-АККАУНТЫ", "Профили и альт-аккаунты",
     "Имена профилей из launcher_profiles.json в папках клиента (информация для стаффа)", "СОБРАТЬ"),
    ("report", "💾  ОТЧЁТ", "Отчёт проверки",
     "Сохранить результат как .txt (для Discord/ЛС), JSON или открыть HTML-версию", "СОХРАНИТЬ .TXT"),
]

MODES = [
    "Быстрая (стандартные папки)",
    "Глубокая: мой профиль",
    "Глубокая: диск C:\\",
    "Глубокая: папка вручную...",
]

ELEVATED_MARKER = "--elevated-relaunch"


# ---------------------------------------------------------------------------
# Чистые хелперы (тестируются без дисплея)
# ---------------------------------------------------------------------------

def parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def level_for_weight(weight: int) -> str:
    if weight >= 90:
        return "КРИТ"
    if weight >= 60:
        return "ВЫСОКИЙ"
    if weight >= 30:
        return "СРЕДНИЙ"
    if weight >= 1:
        return "НИЗКИЙ"
    return "ИНФО"


def score_color(score: int) -> str:
    """Цвет вердикта по скорингу (совместимость со старым GUI/тестами)."""
    if score >= 90:
        return LEVEL_COLORS["КРИТ"]
    if score >= 60:
        return LEVEL_COLORS["ВЫСОКИЙ"]
    if score >= 30:
        return LEVEL_COLORS["СРЕДНИЙ"]
    return "#2ecc71"


def metrics(findings: list[dict], scanned_at: str = "") -> dict:
    """Счётчики для карточек: всего / критичных / следов за 30д / самописов + таймлайн."""
    base = parse_iso(scanned_at) or datetime.now(timezone.utc)
    traces_30d = 0
    timeline = {"24ч": 0, "7д": 0, "30д": 0}
    selfmade_paths: set[str] = set()
    for f in findings:
        modified = parse_iso(str(f.get("modified", "")))
        if modified is not None:
            age = base - modified
            if age <= timedelta(hours=24):
                timeline["24ч"] += 1
            if age <= timedelta(days=7):
                timeline["7д"] += 1
            if age <= timedelta(days=30):
                timeline["30д"] += 1
                if f.get("category") == "artifact":
                    traces_30d += 1
        if f.get("category") == "jar" or str(f.get("path", "")).lower().endswith(".jar"):
            selfmade_paths.add(str(f.get("path", "")))
    return {
        "total": len(findings),
        "critical": sum(1 for f in findings if int(f.get("weight", 0)) >= 85),
        "traces_30d": traces_30d,
        "selfmade": len(selfmade_paths),
        "timeline": timeline,
    }


def finding_to_row(f: dict) -> dict:
    detail = (
        f"{f.get('name', '')}\n"
        f"Уровень: {level_for_weight(int(f.get('weight', 0)))} (вес {f.get('weight', 0)})  |  Тип: {f.get('category', '')}\n"
        f"Путь: {f.get('path', '')}\n"
        f"Изменён: {f.get('modified', '')}\n"
        f"SHA-256: {f.get('sha256', '')}\n\n"
        f"{f.get('evidence', '')}"
    )
    return {
        "level": level_for_weight(int(f.get("weight", 0))),
        "type": str(f.get("category", "")),
        "name": str(f.get("name", "")),
        "details": str(f.get("path", "")),
        "path": str(f.get("path", "")),
        "detail_text": detail,
    }


def findings_to_rows(findings: list[dict]) -> list[dict]:
    rows = []
    for f in findings:
        row = finding_to_row(f)
        row["weight"] = int(f.get("weight", 0))
        rows.append(row)
    rows.sort(key=lambda r: -r["weight"])
    return rows


def filter_rows(rows: list[dict], level_filter: str = "Все", query: str = "") -> list[dict]:
    out = rows
    if level_filter and level_filter != "Все":
        if level_filter == "Критичные":
            out = [r for r in out if r["level"] in ("КРИТ", "ВЫСОКИЙ")]
        elif level_filter == "Средние и выше":
            out = [r for r in out if r["level"] in ("КРИТ", "ВЫСОКИЙ", "СРЕДНИЙ")]
        else:
            out = [r for r in out if r["level"] == level_filter]
    if query:
        q = query.lower()
        out = [r for r in out if q in " ".join(
            [r["level"], r["type"], r["name"], r["details"], r["path"]]).lower()]
    return out


def stage_percent(message: str) -> int:
    text = message.lower()
    if "формирование отчёта" in text:
        return 95
    if "службы" in text or "usb" in text or "скрипт" in text:
        return 90
    if "процесс" in text:
        return 85
    if "prefetch" in text or "recent" in text or "следы" in text:
        return 70
    if "глубокая" in text:
        return 60
    if "downloads" in text:
        return 45
    if "сканирование файлов" in text:
        return 55
    if "minecraft" in text:
        return 25
    if "стандарт" in text:
        return 10
    return 50


def is_admin() -> bool:
    """Windows: IsUserAnAdmin; прочие ОС: euid==0 (для тестов/CLI-контекста)."""
    if sys.platform.startswith("win"):
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def decide_elevation(*, is_windows: bool, admin: bool, already_tried: bool) -> str:
    """proceed | proceed_limited | relaunch"""
    if not is_windows or admin:
        return "proceed"
    if already_tried:
        return "proceed_limited"
    return "relaunch"


def build_relaunch_command(argv: list[str]) -> tuple[str, str]:
    """(исполняемый файл, строка параметров) для перезапуска от администратора.

    Замороженный .exe: запускаем сам exe с аргументами.
    Запуск из .py:     python <путь к gui_app.py> <аргументы>.
    Запуск модулем:    python -m prover_check.gui <аргументы>.
    Раньше здесь всегда был sys.executable без точки входа — из исходников
    перезапуск просто не стартовал.
    """
    import subprocess as _sp

    marker_args = list(argv) + [ELEVATED_MARKER]
    if getattr(sys, "frozen", False):
        return sys.executable, _sp.list2cmdline(marker_args)
    entry = sys.argv[0] if sys.argv else ""
    if entry.endswith(".py"):
        return sys.executable, _sp.list2cmdline(
            [os.path.abspath(entry)] + marker_args)
    return sys.executable, _sp.list2cmdline(
        ["-m", "prover_check.gui"] + marker_args)


def ensure_elevation(argv: list[str] | None = None) -> bool:
    """На Windows без админа — перезапуск через UAC. True = можно работать дальше."""
    args = list(sys.argv[1:]) if argv is None else list(argv)
    decision = decide_elevation(
        is_windows=sys.platform.startswith("win"),
        admin=is_admin(),
        already_tried=ELEVATED_MARKER in args,
    )
    if decision != "relaunch":
        return True
    try:
        import ctypes
        import subprocess as _sp

        exe_path, params = build_relaunch_command(args)
        result = ctypes.windll.shell32.ShellExecuteW(  # type: ignore[attr-defined]
            None, "runas", exe_path, params, None, 1)
        if int(result) > 32:
            return False  # новый процесс запущен, этот закрываем
        ctypes.windll.user32.MessageBoxW(  # type: ignore[attr-defined]
            None,
            "Prover Check нужны права администратора для полной проверки "
            "(Prefetch, процессы, службы).\n\nБез них проверка будет неполной — "
            "программа закроется. Запустите снова и нажмите «Да» в запросе Windows.",
            "Prover Check — нужны права администратора", 0x10)
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# GUI (только если доступен tkinter)
# ---------------------------------------------------------------------------

if tk is not None:

    class ProverGUI:
        def __init__(self, root: "tk.Tk") -> None:
            self.root = root
            root.title(f"Prover AC — Проверка ПК  •  v{__version__}")
            root.geometry("1180x720")
            root.minsize(980, 600)
            root.configure(bg=COLORS["bg"])

            self.events: queue.Queue = queue.Queue()
            self._busy = False
            self._percent = 0
            self.full_report: dict | None = None
            self.full_result: ScanResult | None = None
            self.saved_html_path: Path | None = None
            self._deep_manual_root = ""
            self._launcher_manual_root = ""
            self._sig_path = ""
            self._admin = is_admin()
            self._limited = (
                sys.platform.startswith("win") and not self._admin
                and ELEVATED_MARKER in sys.argv
            )

            self.player_var = tk.StringVar()
            self.mode_var = tk.StringVar(value=MODES[0])
            self._section_widgets: dict[str, dict] = {}
            self._rows: dict[str, list[dict]] = {key: [] for key, *_ in SECTIONS}
            self._counter_vars = {
                "total": tk.StringVar(value="0"),
                "critical": tk.StringVar(value="0"),
                "traces": tk.StringVar(value="0"),
                "selfmade": tk.StringVar(value="0"),
            }
            self.timeline_var = tk.StringVar(value="Следы по датам: —")
            self.current_section = "scanner"

            self._setup_styles()
            self._build_sidebar()
            self._build_sections()
            self._show_section("scanner")
            self._poll_events()

        # ------------------------------------------------------------ styles
        def _setup_styles(self) -> None:
            try:
                style = ttk.Style(self.root)
                style.theme_use("clam")
                style.configure("Dark.Treeview",
                                background="#101a2a", foreground=COLORS["text"],
                                fieldbackground="#101a2a", rowheight=23,
                                borderwidth=0, relief="flat")
                style.configure("Dark.Treeview.Heading",
                                background="#1a2740", foreground=COLORS["muted"],
                                borderwidth=0, relief="flat",
                                font=("Segoe UI", 9, "bold"))
                style.map("Dark.Treeview.Heading", background=[("active", "#223354")])
                style.configure("TCombobox", fieldbackground="#182336",
                                foreground=COLORS["text"], padding=3)
            except Exception:
                pass

        def _label(self, parent, text, size=10, bold=False, color=None, **kw):
            return tk.Label(parent, text=text, bg=parent.cget("bg"),
                            fg=color or COLORS["text"],
                            font=("Segoe UI", size, "bold" if bold else "normal"), **kw)

        # ---------------------------------------------------------- sidebar
        def _build_sidebar(self) -> None:
            side = tk.Frame(self.root, bg=COLORS["sidebar"], width=222)
            side.pack(side="left", fill="y")
            side.pack_propagate(False)
            self._sidebar = side

            self._label(side, "◆  Prover AC", size=17, bold=True).pack(anchor="w", padx=18, pady=(20, 0))
            self._label(side, "RASTMI • Screenshare Tool", size=9, color=COLORS["muted"]).pack(anchor="w", padx=18, pady=(0, 14))
            tk.Frame(side, bg=COLORS["border"], height=1).pack(fill="x", padx=14, pady=(0, 10))

            self._nav_buttons: dict[str, tk.Button] = {}
            for key, title, _subtitle, _desc, _btn in SECTIONS:
                btn = tk.Button(
                    side, text=title, anchor="w", relief="flat", bd=0,
                    bg=COLORS["sidebar"], fg=COLORS["muted"],
                    activebackground="#1d2a3f", activeforeground="#ffffff",
                    font=("Segoe UI", 10, "bold"), padx=16, pady=9,
                    cursor="hand2", command=lambda k=key: self._show_section(k),
                )
                btn.pack(fill="x", padx=8, pady=1)
                self._nav_buttons[key] = btn

            tk.Frame(side, bg=COLORS["sidebar"]).pack(fill="both", expand=True)

            card = tk.Frame(side, bg=COLORS["card"], padx=12, pady=10)
            card.pack(fill="x", padx=12, pady=(0, 16))
            dot_color = COLORS["green"] if self._admin and not self._limited else (
                COLORS["orange"] if self._limited else COLORS["muted"])
            row = tk.Frame(card, bg=COLORS["card"])
            row.pack(anchor="w")
            tk.Label(row, text="●", bg=COLORS["card"], fg=dot_color,
                     font=("Segoe UI", 11)).pack(side="left")
            title_txt = "Права Администратора" if self._admin and not self._limited else (
                "Без прав администратора" if self._limited else "Обычный запуск")
            tk.Label(row, text=title_txt, bg=COLORS["card"], fg=dot_color,
                     font=("Segoe UI", 10, "bold")).pack(side="left", padx=(5, 0))
            sub_txt = "Полный доступ (Prefetch, процессы, службы)" if self._admin else (
                "Проверка ограничена — нужен запуск от администратора" if self._limited
                else "Windows: перезапуск с UAC произойдёт сам")
            tk.Label(card, text=sub_txt, bg=COLORS["card"], fg=COLORS["muted"],
                     font=("Segoe UI", 8), wraplength=180, justify="left").pack(anchor="w", pady=(3, 0))

        def _show_section(self, key: str) -> None:
            self.current_section = key
            for name, btn in self._nav_buttons.items():
                active = name == key
                btn.configure(bg="#1d2a3f" if active else COLORS["sidebar"],
                              fg="#ffffff" if active else COLORS["muted"])
            self._section_widgets[key]["frame"].tkraise()

        # ---------------------------------------------------------- sections
        def _build_sections(self) -> None:
            container = tk.Frame(self.root, bg=COLORS["bg"])
            container.pack(side="left", fill="both", expand=True)
            container.grid_rowconfigure(0, weight=1)
            container.grid_columnconfigure(0, weight=1)
            self._container = container
            for key, title, subtitle, desc, btn_text in SECTIONS:
                frame = tk.Frame(container, bg=COLORS["bg"])
                frame.grid(row=0, column=0, sticky="nsew")
                widgets = self._build_section_body(frame, key, title, subtitle, desc, btn_text)
                widgets["frame"] = frame
                self._section_widgets[key] = widgets

        def _build_section_body(self, frame, key, title, subtitle, desc, btn_text):
            # Шапка-карточка
            header = tk.Frame(frame, bg=COLORS["card"], highlightbackground=COLORS["border"],
                              highlightthickness=1, padx=16, pady=12)
            header.pack(fill="x", padx=14, pady=(14, 8))
            top_row = tk.Frame(header, bg=COLORS["card"])
            top_row.pack(fill="x")
            left = tk.Frame(top_row, bg=COLORS["card"])
            left.pack(side="left", fill="x", expand=True)
            self._label(left, title, size=15, bold=True).pack(anchor="w")
            self._label(left, desc, size=9, color=COLORS["muted"]).pack(anchor="w", pady=(2, 0))

            controls = tk.Frame(top_row, bg=COLORS["card"])
            controls.pack(side="right")
            if key == "scanner":
                self._label(controls, "Ник:", size=9, color=COLORS["muted"]).pack(side="left", padx=(0, 4))
                tk.Entry(controls, textvariable=self.player_var, width=14,
                         bg=COLORS["card2"], fg=COLORS["text"], insertbackground=COLORS["text"],
                         relief="flat").pack(side="left", padx=(0, 8))
                self._label(controls, "Режим:", size=9, color=COLORS["muted"]).pack(side="left", padx=(0, 4))
                combo = ttk.Combobox(controls, textvariable=self.mode_var, values=MODES,
                                     state="readonly", width=30)
                combo.pack(side="left", padx=(0, 10))
                combo.bind("<<ComboboxSelected>>", lambda _e: self._on_mode_changed())
            if key == "launcher":
                tk.Button(
                    controls, text="📁 Папка лаунчера...", bg=COLORS["card2"],
                    fg=COLORS["text"], activebackground="#223354", relief="flat",
                    bd=0, cursor="hand2", font=("Segoe UI", 10, "bold"),
                    padx=14, pady=9, command=self._pick_launcher_folder,
                ).pack(side="left", padx=(0, 8))
            action_btn = tk.Button(
                controls, text=btn_text, bg=COLORS["accent"], fg=COLORS["accent_text"],
                activebackground="#ffffff", relief="flat", bd=0, cursor="hand2",
                font=("Segoe UI", 11, "bold"), padx=18, pady=9,
                command=lambda k=key: self._run_section_action(k),
            )
            action_btn.pack(side="left")

            status_var = tk.StringVar(value="Готово. Нажмите кнопку запуска проверки.")
            self._label(header, "", size=9, color=COLORS["muted"]).pack()  # spacer
            tk.Label(header, textvariable=status_var, bg=COLORS["card"], fg=COLORS["muted"],
                     font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(8, 0))

            if key == "scanner":
                progress = ttk.Progressbar(header, mode="determinate", maximum=100, value=0)
                progress.pack(fill="x", pady=(6, 0))
            else:
                progress = None

            if key == "scanner":
                counters = tk.Frame(frame, bg=COLORS["bg"])
                counters.pack(fill="x", padx=14, pady=(0, 4))
                for i, (c_key, c_title) in enumerate([
                    ("total", "Всего находок"), ("critical", "Критичных"),
                    ("traces", "Следы / 30 дней"), ("selfmade", "Самописов (JAR)"),
                ]):
                    card = tk.Frame(counters, bg=COLORS["card"], highlightbackground=COLORS["border"],
                                    highlightthickness=1, padx=14, pady=10)
                    card.pack(side="left", fill="x", expand=True, padx=(0, 8) if i < 3 else 0)
                    tk.Label(card, textvariable=self._counter_vars[c_key], bg=COLORS["card"],
                             fg=COLORS["text"], font=("Segoe UI", 18, "bold")).pack(anchor="w")
                    tk.Label(card, text=c_title, bg=COLORS["card"], fg=COLORS["muted"],
                             font=("Segoe UI", 9)).pack(anchor="w")
                tk.Label(frame, textvariable=self.timeline_var, bg=COLORS["bg"],
                         fg=COLORS["muted"], font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(2, 0))

            # Поиск + фильтр
            tools = tk.Frame(frame, bg=COLORS["bg"])
            tools.pack(fill="x", padx=14, pady=(8, 4))
            search_var = tk.StringVar()
            search_var.trace_add("write", lambda *_a, k=key: self._render_section(k))
            tk.Label(tools, text="Результаты (выберите строку — подробности справа):",
                     bg=COLORS["bg"], fg=COLORS["text"], font=("Segoe UI", 10, "bold")).pack(side="left")
            tk.Entry(tools, textvariable=search_var, width=26, bg=COLORS["card"],
                     fg=COLORS["text"], insertbackground=COLORS["text"], relief="flat").pack(side="right")
            self._label(tools, "Поиск:", size=9, color=COLORS["muted"]).pack(side="right", padx=(0, 4))
            filter_var = tk.StringVar(value="Все")
            if key == "scanner":
                filter_var.trace_add("write", lambda *_a, k=key: self._render_section(k))
                ttk.Combobox(tools, textvariable=filter_var, state="readonly", width=16,
                             values=["Все", "Критичные", "Средние и выше", "СРЕДНИЙ", "НИЗКИЙ", "ИНФО"]
                             ).pack(side="right", padx=(0, 8))

            # Таблица + детали
            body = tk.Frame(frame, bg=COLORS["bg"])
            body.pack(fill="both", expand=True, padx=14, pady=(2, 6))
            table_frame = tk.Frame(body, bg=COLORS["bg"])
            table_frame.pack(side="left", fill="both", expand=True)
            tree = ttk.Treeview(table_frame, style="Dark.Treeview",
                                columns=("level", "type", "name", "details"),
                                show="headings", selectmode="browse")
            for col, title_txt, width in [
                ("level", "Уровень", 82), ("type", "Тип обнаружения", 130),
                ("name", "Мод / Чит / Артефакт", 250), ("details", "Подробности / путь", 340),
            ]:
                tree.heading(col, text=title_txt)
                tree.column(col, width=width, anchor="w")
            for lvl, color in LEVEL_COLORS.items():
                tree.tag_configure(lvl, foreground=color)
            scroll = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
            tree.configure(yscrollcommand=scroll.set)
            tree.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            tree.bind("<<TreeviewSelect>>", lambda _e, k=key: self._on_row_selected(k))

            details_frame = tk.Frame(body, bg=COLORS["card"], highlightbackground=COLORS["border"],
                                     highlightthickness=1, width=300)
            details_frame.pack(side="left", fill="y", padx=(10, 0))
            details_frame.pack_propagate(False)
            self._label(details_frame, "Подробности", size=10, bold=True).pack(anchor="w", padx=10, pady=(8, 4))
            details = tk.Text(details_frame, bg=COLORS["card"], fg=COLORS["text"],
                              relief="flat", wrap="word", font=("Consolas", 9), padx=8, pady=6)
            details.pack(fill="both", expand=True, padx=4, pady=(0, 8))
            details.insert("1.0", "Выберите находку в таблице — здесь появятся путь, хэш, дата и комментарий сигнатуры.")
            details.configure(state="disabled")

            # Кнопки действий под таблицей
            actions = tk.Frame(frame, bg=COLORS["bg"])
            actions.pack(fill="x", padx=14, pady=(0, 12))
            def _small(text, cmd):
                b = tk.Button(actions, text=text, bg=COLORS["card2"], fg=COLORS["text"],
                              activebackground="#223354", relief="flat", bd=0, cursor="hand2",
                              font=("Segoe UI", 9), padx=12, pady=6, command=cmd)
                b.pack(side="left", padx=(0, 8))
                return b
            _small("Копировать путь", lambda k=key: self._copy_path(k))
            _small("Открыть папку", lambda k=key: self._open_folder(k))
            if key == "scanner":
                _small("Сохранить отчёт (.txt)", lambda: self._save_report("txt"))
            elif key == "report":
                _small("Сохранить .txt", lambda: self._save_report("txt"))
                _small("Сохранить JSON+HTML", lambda: self._save_report("json"))
                _small("Открыть HTML-отчёт", lambda: self._open_html())

            return {
                "tree": tree, "details": details, "status_var": status_var,
                "search_var": search_var, "filter_var": filter_var,
                "action_btn": action_btn, "progress": progress,
            }

        def _pick_launcher_folder(self) -> None:
            """Ручной выбор папки RustMeLauncher (напр. ...\\RustMeLauncher\\current)."""
            initial = self._launcher_manual_root or ""
            if not initial:
                candidates = default_locations().get("launcher", [])
                for cand in candidates:
                    if cand.is_dir():
                        initial = str(cand)
                        break
            path = filedialog.askdirectory(
                title="Папка лаунчера RustMe (обычно ...\\RustMeLauncher\\current)",
                initialdir=initial or None,
            )
            if not path:
                return
            self._launcher_manual_root = path
            self._set_status("launcher", f"Выбрана папка лаунчера: {path} — сканирую...")
            self._start_targeted("launcher")

        def _on_mode_changed(self) -> None:
            if self.mode_var.get() == MODES[3]:
                path = filedialog.askdirectory(title="Папка для глубокой проверки")
                if path:
                    self._deep_manual_root = path
                    self._section_widgets["scanner"]["status_var"].set(
                        f"Глубокая проверка папки: {path}")
                else:
                    self.mode_var.set(MODES[0])

        # ------------------------------------------------------------- rows
        def _render_section(self, key: str) -> None:
            widgets = self._section_widgets[key]
            tree = widgets["tree"]
            for item in tree.get_children():
                tree.delete(item)
            rows = filter_rows(self._rows.get(key, []),
                               widgets["filter_var"].get(), widgets["search_var"].get())
            for idx, row in enumerate(rows):
                tree.insert("", "end", iid=str(idx),
                            values=(row["level"], row["type"], row["name"], row["details"]),
                            tags=(row["level"],))
            if not rows:
                has_data = bool(self._rows.get(key))
                hint = ("Ничего не найдено по фильтру/поиску." if has_data else
                        "Пусто — нажмите кнопку проверки выше (или «СКАНИРОВАТЬ» этого раздела).")
                tree.insert("", "end", iid="placeholder",
                            values=("ИНФО", "—", hint, ""), tags=("ИНФО",))
            widgets["_visible_rows"] = rows

        def _on_row_selected(self, key: str) -> None:
            widgets = self._section_widgets[key]
            selected = widgets["tree"].focus()
            rows = widgets.get("_visible_rows", [])
            try:
                row = rows[int(selected)]
            except (ValueError, IndexError, TypeError):
                return
            details = widgets["details"]
            details.configure(state="normal")
            details.delete("1.0", "end")
            details.insert("1.0", row["detail_text"])
            details.configure(state="disabled")

        def _selected_row(self, key: str) -> dict | None:
            widgets = self._section_widgets[key]
            selected = widgets["tree"].focus()
            rows = widgets.get("_visible_rows", [])
            try:
                return rows[int(selected)]
            except (ValueError, IndexError, TypeError):
                return None

        # ----------------------------------------------------------- actions
        def _set_status(self, key: str, text: str) -> None:
            self._section_widgets[key]["status_var"].set(text)

        def _run_section_action(self, key: str) -> None:
            if self._busy:
                return
            if key == "scanner":
                self._start_full_scan()
            elif key == "report":
                if self.full_report:
                    self._save_report("txt")
                else:
                    self._set_status(key, "Сначала запустите проверку во вкладке «Сканер читов».")
                    self._show_section("scanner")
            else:
                self._start_targeted(key)

        def _start_full_scan(self) -> None:
            mode = self.mode_var.get()
            deep_root = ""
            deep = False
            max_files = 2500
            if mode == MODES[1]:
                deep, deep_root, max_files = True, str(Path.home()), 60000
            elif mode == MODES[2]:
                deep, deep_root, max_files = True, ("C:\\" if sys.platform.startswith("win") else "/"), 60000
            elif mode == MODES[3]:
                if not self._deep_manual_root:
                    path = filedialog.askdirectory(title="Папка для глубокой проверки")
                    if not path:
                        return
                    self._deep_manual_root = path
                deep, deep_root, max_files = True, self._deep_manual_root, 60000

            request = ScanRequest(
                player=self.player_var.get().strip(),
                use_defaults=True, include_processes=True,
                include_artifacts=True, include_extra=True,
                deep=deep, deep_root=deep_root,
                elevated=is_admin(),
                max_files=max_files,
                max_hash_mb=100,
            )
            self._begin_busy("scanner")
            self._set_status("scanner", "Проверка запущена...")
            thread = threading.Thread(target=self._worker_full, args=(request,), daemon=True)
            thread.start()

        def _worker_full(self, request: ScanRequest) -> None:
            try:
                db = SignatureDB.load(self._sig_path) if self._sig_path else SignatureDB.default()
                report, result = run_scan(
                    request, db=db,
                    progress=lambda m: self.events.put(("progress", "scanner", m)))
                self.events.put(("done_full", (report, result)))
            except Exception:
                self.events.put(("error", ("scanner", traceback.format_exc())))

        def _start_targeted(self, key: str) -> None:
            self._begin_busy(key)
            self._set_status(key, "Сбор данных...")
            thread = threading.Thread(target=self._worker_targeted, args=(key,), daemon=True)
            thread.start()

        def _worker_targeted(self, key: str) -> None:
            try:
                db = SignatureDB.load(self._sig_path) if self._sig_path else SignatureDB.default()
                result = ScanResult()
                if key == "launcher":
                    if self._launcher_manual_root:
                        launcher_dirs = [self._launcher_manual_root]
                    else:
                        launcher_dirs = [str(p) for p in default_locations().get("launcher", [])
                                         if p.is_dir()]
                    report, result = run_scan(
                        ScanRequest(player=self.player_var.get().strip(),
                                    use_defaults=False, launcher_dirs=launcher_dirs,
                                    include_processes=False, include_artifacts=False,
                                    elevated=is_admin()),
                        db=db, progress=lambda m: self.events.put(("progress", key, m)))
                    if not launcher_dirs:
                        result.notes.append(
                            "Папка RustMeLauncher не найдена автоматически. "
                            "Нажмите «Папка лаунчера...» и выберите её вручную "
                            "(обычно %LOCALAPPDATA%\\RustMeLauncher\\current).")
                elif key == "processes":
                    report, result = run_scan(
                        ScanRequest(player=self.player_var.get().strip(),
                                    use_defaults=False, include_processes=True,
                                    include_artifacts=False, elevated=is_admin()),
                        db=db, progress=lambda m: self.events.put(("progress", key, m)))
                elif key == "traces":
                    locs = default_locations()
                    for folder in locs["prefetch"]:
                        scan_artifact_dir(folder, "prefetch", db, result)
                    for folder in locs["recent"]:
                        scan_artifact_dir(folder, "recent", db, result)
                    report = build_report(self.player_var.get().strip(), result, db.version,
                                          elevated=is_admin())
                elif key == "usb":
                    collect_usb_devices(db, result)
                    report = build_report(self.player_var.get().strip(), result, db.version,
                                          elevated=is_admin())
                elif key == "services":
                    collect_services(db, result)
                    report = build_report(self.player_var.get().strip(), result, db.version,
                                          elevated=is_admin())
                elif key == "scripts":
                    roots = [str(p) for p in (Path.home() / "Downloads", Path.home() / "Desktop",
                                               Path.home() / "Documents") if p.is_dir()]
                    scan_scripts(roots, db, result)
                    report = build_report(self.player_var.get().strip(), result, db.version,
                                          elevated=is_admin())
                elif key == "accounts":
                    mc_dirs = [str(p) for p in default_locations()["minecraft"] if p.is_dir()]
                    collect_alt_accounts(mc_dirs, result)
                    report = build_report(self.player_var.get().strip(), result, db.version,
                                          elevated=is_admin())
                else:
                    report = build_report(self.player_var.get().strip(), result, db.version)
                self.events.put(("done_section", (key, report, result)))
            except Exception:
                self.events.put(("error", (key, traceback.format_exc())))

        def _begin_busy(self, key: str) -> None:
            self._busy = True
            self._percent = 0
            self._section_widgets[key]["action_btn"].configure(state="disabled")
            if key == "scanner":
                self._section_widgets["scanner"]["progress"]["value"] = 0

        def _end_busy(self, key: str) -> None:
            self._busy = False
            self._section_widgets[key]["action_btn"].configure(state="normal")

        # ------------------------------------------------------------- poll
        def _poll_events(self) -> None:
            try:
                while True:
                    event = self.events.get_nowait()
                    kind = event[0]
                    if kind == "progress":
                        _, key, msg = event
                        self._set_status(key, str(msg))
                        if key == "scanner":
                            self._percent = max(self._percent, stage_percent(str(msg)))
                            self._section_widgets["scanner"]["progress"]["value"] = self._percent
                    elif kind == "done_full":
                        report, result = event[1]
                        self._on_full_done(report, result)
                    elif kind == "done_section":
                        key, report, result = event[1]
                        self._on_section_done(key, report, result)
                    elif kind == "error":
                        key, tb_text = event[1]
                        self._end_busy(key)
                        self._set_status(key, "Ошибка — см. окно ошибки.")
                        messagebox.showerror("Ошибка проверки", tb_text[-1500:])
            except queue.Empty:
                pass
            self.root.after(100, self._poll_events)

        # ---------------------------------------------------------- results
        def _populate_all_sections(self, report: dict, result: ScanResult) -> None:
            findings = report["findings"]
            self._rows["scanner"] = findings_to_rows(findings)
            self._rows["launcher"] = self._launcher_rows(report, result)
            self._rows["processes"] = self._processes_rows(report, result)
            self._rows["traces"] = self._traces_rows(report, result)
            self._rows["usb"] = self._usb_rows(report, result)
            self._rows["services"] = self._services_rows(report, result)
            self._rows["scripts"] = self._scripts_rows(report, result)
            self._rows["accounts"] = self._accounts_rows(result)
            self._rows["report"] = self._report_rows(report)
            for key in self._rows:
                self._render_section(key)

        def _on_full_done(self, report: dict, result: ScanResult) -> None:
            self.full_report = report
            self.full_result = result
            self.saved_html_path = None
            self._end_busy("scanner")
            self._section_widgets["scanner"]["progress"]["value"] = 100
            self._populate_all_sections(report, result)

            m = metrics(report["findings"], report.get("scanned_at", ""))
            self._counter_vars["total"].set(str(m["total"]))
            self._counter_vars["critical"].set(str(m["critical"]))
            self._counter_vars["traces"].set(str(m["traces_30d"]))
            self._counter_vars["selfmade"].set(str(m["selfmade"]))
            tl = m["timeline"]
            self.timeline_var.set(
                f"Следы по датам:  за 24ч — {tl['24ч']}   ·   за 7 дней — {tl['7д']}   ·   за 30 дней — {tl['30д']}"
                f"    |    Скоринг: {report['score']} / 100 — {report['verdict']}")
            score = int(report["score"])
            self._set_status(
                "scanner",
                f"Готово. Скоринг {score}/100 ({report['verdict']}). "
                "Остальные разделы заполнены этой же проверкой. Решение принимает стафф.")
            for key in ("launcher", "processes", "traces", "usb", "services", "scripts", "accounts", "report"):
                self._set_status(key, f"Данные от полной проверки • {report.get('scanned_at', '')[:19].replace('T', ' ')}")

        def _on_section_done(self, key: str, report: dict, result: ScanResult) -> None:
            self._end_busy(key)
            if key == "traces":
                self._rows[key] = self._traces_rows(report, result)
            elif key == "usb":
                self._rows[key] = self._usb_rows(report, result)
            elif key == "services":
                self._rows[key] = self._services_rows(report, result)
            elif key == "scripts":
                self._rows[key] = self._scripts_rows(report, result)
            elif key == "accounts":
                self._rows[key] = self._accounts_rows(result)
            elif key == "launcher":
                self._rows[key] = self._launcher_rows(report, result)
            elif key == "processes":
                self._rows[key] = self._processes_rows(report, result)
            self._render_section(key)
            self._set_status(key, "Готово.")

        # ------------------------------------------------------- row builders
        @staticmethod
        def _info_row(type_name: str, name: str, details: str, path: str = "", extra: str = "") -> dict:
            return {"level": "ИНФО", "type": type_name, "name": name, "details": details,
                    "path": path,
                    "detail_text": f"{name}\nТип: {type_name}\n{details}\n{extra}".strip()}

        def _launcher_rows(self, report, result) -> list[dict]:
            launcher_roots = [
                p[: -len(" [launcher]")] if p.endswith(" [launcher]") else p
                for p in report.get("scanned_paths", []) if "[launcher]" in p
            ]
            def _in_launcher(path: str) -> bool:
                return any(path.startswith(r) for r in launcher_roots)
            rows = [finding_to_row(f) for f in report["findings"]
                    if f.get("category") == "jvm" or _in_launcher(str(f.get("path", "")))]
            for mc_dir in report["inventory"].get("launcher_mc_dirs", []):
                rows.append(self._info_row("Клиентская папка", mc_dir, mc_dir, mc_dir,
                                           "Найдена рекурсивно внутри папки лаунчера"))
            for entry in report["inventory"].get("launcher_structure", []):
                kind = "Папка" if entry.get("is_dir") else "Файл"
                size_txt = "" if entry.get("is_dir") else f"{entry.get('size', 0)} байт"
                rows.append(self._info_row(
                    f"Структура лаунчера ({kind})", entry["name"],
                    size_txt, entry["name"],
                    f"Изменён: {entry.get('modified', '')}"))
            for mod in report["inventory"].get("mods", []):
                rows.append(self._info_row("Мод (инвентарь)", mod["name"],
                                           mod.get("path", ""),
                                           mod.get("path", ""),
                                           f"SHA-256: {mod.get('sha256', '')}\nИзменён: {mod.get('modified', '')}"))
            for pack in report["inventory"].get("resourcepacks", []):
                rows.append(self._info_row("Ресурспак", pack["name"], pack.get("modified", "")))
            for ver in report["inventory"].get("versions", []):
                rows.append(self._info_row("Версия клиента", ver, ""))
            return rows

        def _processes_rows(self, report, result) -> list[dict]:
            rows = [finding_to_row(f) for f in report["findings"]
                    if f.get("category") in ("process", "jvm")]
            for proc in report["inventory"].get("java_processes", []):
                rows.append(self._info_row(
                    "Java-процесс", f"{proc.get('name', '')} (PID {proc.get('pid', '')})",
                    str(proc.get("cmdline", ""))[:300]))
            return rows

        def _traces_rows(self, report, result) -> list[dict]:
            rows = [finding_to_row(f) for f in report["findings"] if f.get("category") == "artifact"]
            seen = {r["path"] for r in rows}
            for art in report["inventory"].get("artifact_files", []):
                if art.get("name") in seen:
                    continue
                rows.append(self._info_row(
                    f"След запуска ({art.get('kind', '')})", art["name"],
                    art.get("modified", ""), art.get("name", ""),
                    f"Дата следа: {art.get('modified', '')}"))
            return rows

        def _usb_rows(self, report, result) -> list[dict]:
            rows = [finding_to_row(f) for f in report["findings"] if f.get("category") == "usb"]
            for dev in report["inventory"].get("usb_devices", []):
                rows.append(self._info_row(
                    "USB-устройство", f"VID_{dev.get('vid')} PID_{dev.get('pid')}",
                    f"serial={dev.get('serial', '')}", dev.get("raw", ""), dev.get("raw", "")))
            return rows

        def _services_rows(self, report, result) -> list[dict]:
            rows = [finding_to_row(f) for f in report["findings"] if f.get("category") == "service"]
            for svc in report["inventory"].get("services", []):
                rows.append(self._info_row(
                    "Служба/драйвер", svc["name"],
                    f"{svc.get('state', '')} — {svc.get('display', '')}"))
            total = report["inventory"].get("services_count", 0)
            if total:
                rows.append(self._info_row("Инвентарь служб", f"Всего проверено: {total}",
                                           "Подозрительные по именам — строками выше"))
            return rows

        def _scripts_rows(self, report, result) -> list[dict]:
            rows = [finding_to_row(f) for f in report["findings"] if f.get("category") == "script"]
            seen = {r["path"] for r in rows}
            for script in report["inventory"].get("scripts", []):
                if script.get("path") in seen:
                    continue
                rows.append(self._info_row("Скрипт (инвентарь)", script["name"],
                                           script.get("path", ""), script.get("path", ""),
                                           f"Изменён: {script.get('modified', '')}"))
            return rows

        def _accounts_rows(self, result: ScanResult | None) -> list[dict]:
            if result is None:
                return []
            return [self._info_row("Профиль", a["account"], a.get("source", ""), a.get("source", ""))
                    for a in result.inventory.get("alt_accounts", [])]

        def _report_rows(self, report: dict) -> list[dict]:
            return [
                self._info_row("Отчёт", f"Игрок: {report.get('player') or '—'}",
                               f"Скоринг {report.get('score')}/100 — {report.get('verdict', '')}"),
                self._info_row("Отчёт", "Время проверки",
                               f"{report.get('scanned_at', '')} • elevated(админ)={report.get('elevated')}"),
                self._info_row("Отчёт", "Проверенные пути",
                               f"Путей: {len(report.get('scanned_paths', []))}",
                               "", "\n".join(report.get("scanned_paths", []))),
            ]

        # ------------------------------------------------------------- file ops
        def _copy_path(self, key: str) -> None:
            row = self._selected_row(key)
            if not row or not row["path"]:
                self._set_status(key, "Сначала выберите строку с путём.")
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(row["path"])
            self._set_status(key, f"Путь скопирован: {row['path']}")

        def _open_folder(self, key: str) -> None:
            row = self._selected_row(key)
            if not row or not row["path"]:
                self._set_status(key, "Сначала выберите строку.")
                return
            target = Path(row["path"])
            folder = target if target.is_dir() else target.parent
            try:
                if sys.platform.startswith("win"):
                    os.startfile(folder)  # type: ignore[attr-defined]
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", str(folder)])
                else:
                    subprocess.Popen(["xdg-open", str(folder)])
            except Exception as exc:
                messagebox.showerror("Не удалось открыть папку", str(exc))

        def _save_report(self, kind: str) -> None:
            if not self.full_report:
                messagebox.showwarning("Нет отчёта", "Сначала запустите проверку во вкладке «Сканер читов».")
                return
            if kind == "txt":
                path = filedialog.asksaveasfilename(
                    title="Сохранить отчёт (.txt)", initialfile="prover-report.txt",
                    defaultextension=".txt", filetypes=[("Текст", "*.txt")])
                if path:
                    write_text(self.full_report, path)
                    self._set_status("scanner", f"Текстовый отчёт сохранён: {path}")
                    self._set_status("report", f"Текстовый отчёт сохранён: {path}")
            else:
                path = filedialog.asksaveasfilename(
                    title="Сохранить JSON-отчёт", initialfile="prover-report.json",
                    defaultextension=".json", filetypes=[("JSON", "*.json")])
                if path:
                    json_path = Path(path)
                    html_path = json_path.with_suffix(".html")
                    write_json(self.full_report, json_path)
                    write_html(self.full_report, html_path)
                    self.saved_html_path = html_path
                    self._set_status("report", f"Отчёты сохранены: {json_path} и {html_path}")

        def _open_html(self) -> None:
            if self.saved_html_path and self.saved_html_path.is_file():
                webbrowser.open(self.saved_html_path.resolve().as_uri())
            else:
                messagebox.showwarning("Нет файла", "Сначала сохраните JSON+HTML во вкладке «Отчёт».")


def main(argv: list[str] | None = None) -> int:
    if tk is None:
        print(
            "Ошибка: Tkinter не найден в этой сборке Python.\n"
            "Установите Python с Tkinter (на Windows он встроен) "
            "или используйте консольный режим: python -m prover_check --help",
            file=sys.stderr,
        )
        return 1
    if not ensure_elevation(argv):
        return 2
    try:
        root = tk.Tk()
    except Exception as exc:  # нет дисплея (сервер/CI)
        print(
            f"Ошибка: не удалось открыть окно ({exc}).\n"
            "На машине без графического дисплея используйте консольный режим: "
            "python -m prover_check --consent",
            file=sys.stderr,
        )
        return 1
    ProverGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
