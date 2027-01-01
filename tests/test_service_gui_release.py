import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "packaging"))

from prover_check import gui as gui_module  # импорт обязан работать без дисплея
from prover_check.service import ScanRequest, run_scan
from prover_check.signatures import SignatureDB

DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "signatures.json"


class TestService(unittest.TestCase):
    def setUp(self):
        self.db = SignatureDB.load(DB_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_run_scan_dirty_dir_and_progress(self):
        downloads = self.root / "Downloads"
        downloads.mkdir()
        (downloads / "Loader.exe").write_bytes(b"x")
        (downloads / "akcel.dll").write_bytes(b"x")

        messages: list[str] = []
        report, _result = run_scan(
            ScanRequest(player="Tester", roots=[str(downloads)], use_defaults=False,
                        include_processes=False),
            db=self.db, progress=messages.append,
        )
        self.assertEqual(report["player"], "Tester")
        self.assertGreaterEqual(report["score"], 90)
        self.assertTrue(messages, "progress callback должен вызываться")
        self.assertTrue(any("отчёт" in m.lower() for m in messages))

    def test_run_scan_clean_dir(self):
        clean = self.root / "clean"
        clean.mkdir()
        (clean / "notes.txt").write_text("hi", encoding="utf-8")
        report, _ = run_scan(
            ScanRequest(roots=[str(clean)], use_defaults=False, include_processes=False),
            db=self.db,
        )
        self.assertEqual(report["score"], 0)


class TestGuiHelpers(unittest.TestCase):
    def test_stage_percent_monotonic_idea(self):
        self.assertLess(gui_module.stage_percent("Стандартные папки Minecraft..."), 50)
        self.assertGreater(
            gui_module.stage_percent("Проверка запущенных процессов..."),
            gui_module.stage_percent("Downloads и Desktop..."),
        )
        self.assertEqual(gui_module.stage_percent("Формирование отчёта..."), 95)

    def test_score_color_bands(self):
        self.assertNotEqual(gui_module.score_color(0), gui_module.score_color(95))
        self.assertNotEqual(gui_module.score_color(35), gui_module.score_color(70))

    def test_gui_module_importable_headless(self):
        # В CI/сервере окна нет: импорт и main() не должны падать трейсбеком.
        self.assertTrue(hasattr(gui_module, "main"))
        self.assertTrue(hasattr(gui_module, "stage_percent"))


class TestReleaseBuilder(unittest.TestCase):
    def test_build_release_zip_contents(self):
        import build_release

        with tempfile.TemporaryDirectory() as tmp:
            zip_path, sums_path = build_release.build_release(tmp)
            self.assertTrue(zip_path.is_file())
            self.assertTrue(sums_path.is_file())
            self.assertIn(build_release.read_version(), zip_path.name)

            with zipfile.ZipFile(zip_path) as zf:
                names = set(zf.namelist())
            for expected in (
                "ProverCheck/gui_app.py",
                "ProverCheck/signatures/signatures.json",
                "ProverCheck/prover_check/gui.py",
                "ProverCheck/prover_check/service.py",
                "ProverCheck/README.md",
            ):
                self.assertIn(expected, names)
            self.assertFalse(any("__pycache__" in n for n in names))

            sums = sums_path.read_text(encoding="utf-8")
            self.assertIn(zip_path.name, sums)
            self.assertEqual(len(sums.split()[0]), 64)


if __name__ == "__main__":
    unittest.main()
