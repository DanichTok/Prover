import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prover_check import gui as gui_module
from prover_check.models import ScanResult
from prover_check.report import build_report, write_text
from prover_check.scanners import (
    collect_alt_accounts,
    parse_sc_query,
    parse_usbstor_names,
    scan_deep_tree,
    scan_scripts,
)
from prover_check.signatures import SignatureDB

DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "signatures.json"


class TestElevationLogic(unittest.TestCase):
    def test_decide_elevation_matrix(self):
        d = gui_module.decide_elevation
        self.assertEqual(d(is_windows=False, admin=False, already_tried=False), "proceed")
        self.assertEqual(d(is_windows=True, admin=True, already_tried=False), "proceed")
        self.assertEqual(d(is_windows=True, admin=False, already_tried=False), "relaunch")
        self.assertEqual(d(is_windows=True, admin=False, already_tried=True), "proceed_limited")


class TestMetricsAndRows(unittest.TestCase):
    def test_metrics_timeline_and_selfmade(self):
        findings = [
            {"weight": 95, "category": "hash", "name": "X", "path": "C:/a.dll",
             "modified": "2027-01-01T10:00:00+00:00", "sha256": "", "evidence": ""},
            {"weight": 85, "category": "jar", "name": "Meriada", "path": "C:/mods/m.jar",
             "modified": "2026-12-20T10:00:00+00:00", "sha256": "", "evidence": ""},
            {"weight": 50, "category": "artifact", "name": "Loader (след)", "path": "C:/P/LOADER.pf",
             "modified": "2026-12-31T13:00:00+00:00", "sha256": "", "evidence": ""},
        ]
        m = gui_module.metrics(findings, "2027-01-01T12:00:00+00:00")
        self.assertEqual(m["total"], 3)
        self.assertEqual(m["critical"], 2)
        self.assertEqual(m["traces_30d"], 1)
        self.assertEqual(m["selfmade"], 1)
        self.assertEqual(m["timeline"]["24ч"], 2)
        self.assertEqual(m["timeline"]["30д"], 3)

    def test_filter_rows(self):
        rows = gui_module.findings_to_rows([
            {"weight": 95, "category": "hash", "name": "BadThing", "path": "a.dll",
             "modified": "", "sha256": "", "evidence": ""},
            {"weight": 10, "category": "file", "name": "Loader.exe", "path": "b.exe",
             "modified": "", "sha256": "", "evidence": ""},
        ])
        self.assertEqual(rows[0]["name"], "BadThing")
        self.assertEqual(len(gui_module.filter_rows(rows, "Критичные")), 1)
        self.assertEqual(len(gui_module.filter_rows(rows, "Все", "loader")), 1)

    def test_write_text_report(self):
        db = SignatureDB.load(DB_PATH)
        result = ScanResult()
        result.inventory["alt_accounts"].append({"account": "AltNick", "source": "x.json"})
        report = build_report("Player1", result, db.version, elevated=True)
        report["findings"] = [{
            "weight": 85, "category": "jar", "name": "Meriada", "path": "C:/m.jar",
            "modified": "", "sha256": "abc", "evidence": "test",
        }]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.txt"
            write_text(report, out)
            text = out.read_text(encoding="utf-8")
        self.assertIn("Player1", text)
        self.assertIn("Meriada", text)
        self.assertIn("AltNick", text)
        self.assertIn("Права админа: True", text)


class TestCollectors(unittest.TestCase):
    def setUp(self):
        self.db = SignatureDB.load(DB_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_sc_query(self):
        sample = (
            "SERVICE_NAME: Spooler\nDISPLAY_NAME: Print Spooler\n"
            "        TYPE               : 10  WIN32_OWN_PROCESS\n"
            "        STATE              : 4  RUNNING\n\n"
            "SERVICE_NAME: BadSpooferSvc\nDISPLAY_NAME: Spoofer driver\n"
            "        STATE              : 1  STOPPED\n"
        )
        entries = parse_sc_query(sample)
        self.assertEqual([e["name"] for e in entries], ["Spooler", "BadSpooferSvc"])
        self.assertEqual(entries[0]["state"], "RUNNING")

    def test_parse_usbstor(self):
        devs = parse_usbstor_names([r"VID_1234&PID_ABCD\Serial123&0", "NoVidHere"])
        self.assertEqual(devs[0]["vid"], "1234")
        self.assertEqual(devs[0]["pid"], "ABCD")
        self.assertIn("Serial123", devs[0]["serial"])

    def test_deep_scan_renamed_jar(self):
        deep = self.root / "deep"
        deep.mkdir()
        renamed = deep / "innocent.dat"
        with zipfile.ZipFile(renamed, "w") as zf:
            zf.writestr("meriada/Main.class", b"x")
        (deep / "readme.txt").write_text("hello", encoding="utf-8")

        result = ScanResult()
        scan_deep_tree(deep, self.db, result)
        self.assertTrue(any(f.category == "jar" for f in result.findings), result.findings)
        self.assertGreaterEqual(result.inventory["deep_candidates"], 1)

    def test_alt_accounts_and_scripts(self):
        mc = self.root / ".minecraft"
        mc.mkdir(parents=True)
        (mc / "launcher_profiles.json").write_text(
            json.dumps({"profiles": {"MainNick": {}, "AltNick99": {}}}), encoding="utf-8")
        result = ScanResult()
        collect_alt_accounts([mc], result)
        accounts = {a["account"] for a in result.inventory["alt_accounts"]}
        self.assertEqual(accounts, {"MainNick", "AltNick99"})

        folder = self.root / "Downloads"
        folder.mkdir()
        (folder / "my_autoclicker.ahk").write_text("x", encoding="utf-8")
        (folder / "notes.txt").write_text("x", encoding="utf-8")
        scan_scripts([folder], self.db, result)
        self.assertTrue(any(f.category == "script" for f in result.findings))
        self.assertEqual(len(result.inventory["scripts"]), 1)

    def test_gui_dark_sections_present(self):
        keys = [s[0] for s in gui_module.SECTIONS]
        for expected in ("scanner", "launcher", "processes", "traces", "usb",
                         "services", "scripts", "accounts", "report"):
            self.assertIn(expected, keys)
        self.assertIn("bg", gui_module.COLORS)
        self.assertIn("sidebar", gui_module.COLORS)


if __name__ == "__main__":
    unittest.main()
