"""Графический интерфейс Prover Check (Tkinter, стандартная библиотека).

Запуск:  python -m prover_check.gui   или   python gui_app.py

Модуль безопасно импортируется без tkinter/дисплея (для тестов и CLI):
окно создаётся только в main().
"""

from __future__ import annotations

import queue
import sys
import threading
import traceback
import webbrowser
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
from .service import ScanRequest, run_scan
from .signatures import SignatureDB

SCOPE_TEXT = (
    "Проверка локальная и добровольная: папки Minecraft/лаунчера, "
    "Downloads, Desktop, процессы, Prefetch/Recent (Windows). "
    "Пароли, куки, история браузера и личные документы не собираются. "
    "Сеть не используется, отчёт остаётся файлом на этом ПК."
)


def stage_percent(message: str) -> int:
    """Грубая привязка текстовых этапов сканера к прогрессу 0..100."""
    text = message.lower()
    if "формирование отчёта" in text:
        return 95
    if "процесс" in text:
        return 85
    if "prefetch" in text or "recent" in text or "следы запуска" in text:
        return 70
    if "downloads" in text or "desktop" in text:
        return 45
    if "сканирование файлов" in text:
        return 55
    if "minecraft" in text:
        return 25
    if "стандарт" in text:
        return 10
    return 50


def score_color(score: int) -> str:
    if score >= 90:
        return "#c0392b"  # критично
    if score >= 60:
        return "#e67e22"  # подозрительно
    if score >= 30:
        return "#b7950b"  # наблюдение
    return "#1e8449"  # чисто


if tk is not None:

    class ProverGUI:
        def __init__(self, root: "tk.Tk") -> None:
            self.root = root
            root.title(f"Prover Check v{__version__} — проверка ПК (RASTMI/RustMe)")
            root.geometry("940x660")
            root.minsize(760, 520)

            self.events: queue.Queue = queue.Queue()
            self.last_report: dict | None = None
            self.saved_html_path: Path | None = None
            self.extra_paths: list[tuple[str, str]] = []  # (kind, path)
            self._percent = 0

            self.player_var = tk.StringVar()
            self.consent_var = tk.BooleanVar(value=False)
            self.defaults_var = tk.BooleanVar(value=True)
            self.processes_var = tk.BooleanVar(value=True)
            self.artifacts_var = tk.BooleanVar(value=True)
            self.sig_label_var = tk.StringVar(value="Сигнатуры: авто (из папки программы)")
            self._sig_path = ""

            self._build_widgets()
            self._poll_events()
            self._update_start_button()

        # ------------------------------------------------------------------ UI
        def _build_widgets(self) -> None:
            root = self.root

            top = ttk.Frame(root, padding=10)
            top.pack(fill="x")
            ttk.Label(top, text="Ник проверяемого игрока:").pack(side="left")
            ttk.Entry(top, textvariable=self.player_var, width=32).pack(side="left", padx=6)
            ttk.Label(top, text=self.sig_label_var).pack(side="right")

            scope = ttk.Frame(root, padding=(10, 0))
            scope.pack(fill="x")
            ttk.Label(scope, text=SCOPE_TEXT, wraplength=900, justify="left").pack(anchor="w")
            ttk.Checkbutton(
                scope,
                text="Игрок добровольно согласен на проверку этого ПК (обязательно)",
                variable=self.consent_var,
                command=self._update_start_button,
            ).pack(anchor="w", pady=(6, 2))

            options = ttk.LabelFrame(root, text="Что сканировать", padding=8)
            options.pack(fill="x", padx=10, pady=6)
            ttk.Checkbutton(options, text="Стандартные места (папки Minecraft, Downloads, Desktop)",
                            variable=self.defaults_var).pack(anchor="w")
            ttk.Checkbutton(options, text="Следы запуска Prefetch / Recent (Windows)",
                            variable=self.artifacts_var).pack(anchor="w")
            ttk.Checkbutton(options, text="Запущенные процессы (Java, инжекторы, лоадеры)",
                            variable=self.processes_var).pack(anchor="w")

            extra = ttk.LabelFrame(root, text="Дополнительно указать папки", padding=8)
            extra.pack(fill="x", padx=10, pady=2)
            self.extra_list = tk.Listbox(extra, height=3)
            self.extra_list.pack(fill="x", pady=(0, 6))
            btns = ttk.Frame(extra)
            btns.pack(fill="x")
            ttk.Button(btns, text="+ Папка", command=lambda: self._pick_extra("root")).pack(side="left", padx=(0, 6))
            ttk.Button(btns, text="+ Папка .minecraft", command=lambda: self._pick_extra("minecraft")).pack(side="left", padx=(0, 6))
            ttk.Button(btns, text="Убрать выбранное", command=self._remove_extra).pack(side="left", padx=(0, 6))
            ttk.Button(btns, text="Файл сигнатур...", command=self._pick_signatures).pack(side="left")

            controls = ttk.Frame(root, padding=10)
            controls.pack(fill="x")
            self.start_button = ttk.Button(controls, text="Начать проверку", command=self._start_scan)
            self.start_button.pack(side="left", padx=(0, 8))
            self.save_button = ttk.Button(controls, text="Сохранить отчёт...", command=self._save_report, state="disabled")
            self.save_button.pack(side="left", padx=(0, 8))
            self.open_button = ttk.Button(controls, text="Открыть HTML-отчёт", command=self._open_html, state="disabled")
            self.open_button.pack(side="left", padx=(0, 8))
            self.score_label = ttk.Label(controls, text="Скоринг: —", font=("Segoe UI", 16, "bold"))
            self.score_label.pack(side="left", padx=12)
            self.verdict_label = ttk.Label(controls, text="")
            self.verdict_label.pack(side="left")

            self.progress = ttk.Progressbar(root, mode="determinate", maximum=100, value=0)
            self.progress.pack(fill="x", padx=10)
            self.status_var = tk.StringVar(value="Готово к работе. Отметьте согласие игрока и нажмите «Начать проверку».")
            ttk.Label(root, textvariable=self.status_var, padding=6).pack(fill="x", anchor="w")

            findings_frame = ttk.LabelFrame(root, text="Находки (двойной клик — подробности)", padding=8)
            findings_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
            columns = ("weight", "category", "name", "path")
            self.tree = ttk.Treeview(findings_frame, columns=columns, show="headings")
            for col, title, width in [
                ("weight", "Вес", 50), ("category", "Тип", 80),
                ("name", "Сигнатура", 280), ("path", "Путь", 420),
            ]:
                self.tree.heading(col, text=title)
                self.tree.column(col, width=width, anchor="w")
            scroll = ttk.Scrollbar(findings_frame, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=scroll.set)
            self.tree.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            self.tree.bind("<Double-1>", lambda _e: self._show_detail())

        # ------------------------------------------------------------ helpers
        def _update_start_button(self) -> None:
            state = "normal" if self.consent_var.get() else "disabled"
            self.start_button.configure(state=state)

        def _pick_extra(self, kind: str) -> None:
            path = filedialog.askdirectory(title="Выберите папку для проверки")
            if not path:
                return
            key = (kind, path)
            if key in self.extra_paths:
                return
            self.extra_paths.append(key)
            label = "[.minecraft]" if kind == "minecraft" else "[папка]"
            self.extra_list.insert("end", f"{label} {path}")

        def _remove_extra(self) -> None:
            for idx in reversed(self.extra_list.curselection()):
                self.extra_list.delete(idx)
                del self.extra_paths[idx]

        def _pick_signatures(self) -> None:
            path = filedialog.askopenfilename(
                title="Выберите signatures.json",
                filetypes=[("Сигнатуры Prover", "signatures.json"), ("JSON", "*.json")],
            )
            if path:
                self._sig_path = path
                self.sig_label_var.set(f"Сигнатуры: {path}")

        # -------------------------------------------------------------- scan
        def _start_scan(self) -> None:
            if not self.consent_var.get():
                messagebox.showwarning("Нужно согласие", "Игрок должен добровольно подтвердить согласие на проверку.")
                return
            roots = [p for kind, p in self.extra_paths if kind == "root"]
            minecraft_dirs = [p for kind, p in self.extra_paths if kind == "minecraft"]
            request = ScanRequest(
                player=self.player_var.get().strip(),
                roots=roots,
                minecraft_dirs=minecraft_dirs,
                use_defaults=self.defaults_var.get(),
                include_processes=self.processes_var.get(),
                include_artifacts=self.artifacts_var.get(),
            )
            if not (request.use_defaults or roots or minecraft_dirs):
                messagebox.showwarning("Нечего сканировать", "Включите стандартные места или добавьте папку вручную.")
                return

            self.last_report = None
            self.saved_html_path = None
            self.save_button.configure(state="disabled")
            self.open_button.configure(state="disabled")
            self.start_button.configure(state="disabled")
            self._percent = 0
            self.progress["value"] = 0
            self.score_label.configure(text="Скоринг: ...")
            self.verdict_label.configure(text="")
            for item in self.tree.get_children():
                self.tree.delete(item)
            self.status_var.set("Запуск проверки...")

            thread = threading.Thread(
                target=self._worker, args=(request, self._sig_path), daemon=True)
            thread.start()

        def _worker(self, request: ScanRequest, sig_path: str) -> None:
            try:
                db = SignatureDB.load(sig_path) if sig_path else SignatureDB.default()
                report, _result = run_scan(
                    request, db=db,
                    progress=lambda msg: self.events.put(("progress", msg)),
                )
                self.events.put(("done", report))
            except Exception:
                self.events.put(("error", traceback.format_exc()))

        def _poll_events(self) -> None:
            try:
                while True:
                    kind, payload = self.events.get_nowait()
                    if kind == "progress":
                        self._percent = max(self._percent, stage_percent(str(payload)))
                        # Файловый этап не даёт откатывать прогресс вниз.
                        if "сканирование файлов" not in str(payload).lower():
                            self.progress["value"] = self._percent
                        else:
                            self.progress["value"] = max(self.progress["value"], 55)
                        self.status_var.set(str(payload))
                    elif kind == "done":
                        self._on_done(payload)
                    elif kind == "error":
                        self._on_error(str(payload))
            except queue.Empty:
                pass
            self.root.after(100, self._poll_events)

        def _on_done(self, report: dict) -> None:
            self.last_report = report
            self.progress["value"] = 100
            self.status_var.set("Проверка завершена. Решение о мерах принимает стафф после ручной проверки.")
            self.start_button.configure(state="normal")
            self.save_button.configure(state="normal")

            score = int(report["score"])
            self.score_label.configure(text=f"Скоринг: {score} / 100", foreground=score_color(score))
            self.verdict_label.configure(text=str(report["verdict"]))

            for f in report["findings"]:
                self.tree.insert("", "end", values=(
                    f["weight"], f["category"], f["name"], f.get("path", "")))
            if not report["findings"]:
                self.tree.insert("", "end", values=("", "", "Находок нет", ""))

        def _on_error(self, tb_text: str) -> None:
            self.start_button.configure(state="normal")
            self.status_var.set("Ошибка проверки — см. сообщение.")
            self.score_label.configure(text="Скоринг: —")
            messagebox.showerror("Ошибка проверки", tb_text[-1500:])

        # ------------------------------------------------------------- report
        def _save_report(self) -> None:
            if not self.last_report:
                return
            from .report import write_html, write_json

            path = filedialog.asksaveasfilename(
                title="Сохранить JSON-отчёт",
                initialfile="prover-report.json",
                defaultextension=".json",
                filetypes=[("JSON-отчёт", "*.json")],
            )
            if not path:
                return
            json_path = Path(path)
            html_path = json_path.with_suffix(".html")
            write_json(self.last_report, json_path)
            write_html(self.last_report, html_path)
            self.saved_html_path = html_path
            self.open_button.configure(state="normal")
            self.status_var.set(f"Отчёты сохранены: {json_path} и {html_path}")
            messagebox.showinfo("Сохранено", f"JSON: {json_path}\nHTML: {html_path}")

        def _open_html(self) -> None:
            if self.saved_html_path and self.saved_html_path.is_file():
                webbrowser.open(self.saved_html_path.resolve().as_uri())
            else:
                messagebox.showwarning("Нет файла", "Сначала сохраните отчёт кнопкой «Сохранить отчёт...».")

        def _show_detail(self) -> None:
            selected = self.tree.focus()
            if not selected or not self.last_report:
                return
            values = self.tree.item(selected, "values")
            if len(values) < 4:
                return
            _weight, _category, name, path = values
            match = next(
                (f for f in self.last_report["findings"]
                 if f["name"] == name and f.get("path", "") == path),
                None,
            )
            if not match:
                return
            win = tk.Toplevel(self.root)
            win.title(f"Находка: {name}")
            win.geometry("720x300")
            text = tk.Text(win, wrap="word", padx=10, pady=10)
            body = (
                f"Сигнатура: {match['name']}\n"
                f"Вес: {match['weight']} | Тип: {match['category']}\n"
                f"Путь: {match.get('path', '')}\n"
                f"Изменён: {match.get('modified', '')}\n"
                f"SHA-256: {match.get('sha256', '')}\n\n"
                f"Комментарий: {match.get('evidence', '')}\n\n"
                "Это не автоматический вердикт: стафф проверяет находку вручную."
            )
            text.insert("1.0", body)
            text.configure(state="disabled")
            text.pack(fill="both", expand=True)


def main(argv: list[str] | None = None) -> int:
    if tk is None:
        print(
            "Ошибка: Tkinter не найден в этой сборке Python.\n"
            "Установите Python с Tkinter (на Windows он встроен) "
            "или используйте консольный режим: python -m prover_check --help",
            file=sys.stderr,
        )
        return 1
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
