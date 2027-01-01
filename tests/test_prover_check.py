import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prover_check.models import ScanResult
from prover_check.report import build_report, write_html, write_json
from prover_check.scanners import scan_minecraft_dir, scan_tree
from prover_check.scoring import compute_score
from prover_check.signatures import SignatureDB

DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "signatures.json"


class TestScanner(unittest.TestCase):
    def setUp(self):
        self.db = SignatureDB.load(DB_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_jar(self, path: Path, entries: list[str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as zf:
            for e in entries:
                zf.writestr(e, b"fake")

    def test_cheat_mod_flagged_legit_mod_not(self):
        mc = self.root / ".minecraft"
        self._make_jar(mc / "mods" / "Meriada_Beta.jar", ["meriada/Main.class"])
        self._make_jar(mc / "mods" / "sodium-fabric.jar", ["net/fabricmc/sodium/Main.class"])
        self._make_jar(mc / "mods" / "optifine.jar", ["net/optifine/Config.class"])

        result = ScanResult()
        scan_minecraft_dir(mc, self.db, result)

        names = {f.name for f in result.findings}
        self.assertTrue(any("Meriada" in n for n in names), names)
        score = compute_score(result.findings)
        self.assertGreaterEqual(score, 60, f"score={score}, findings={result.findings}")

        mod_names = {m["name"] for m in result.inventory["mods"]}
        self.assertIn("sodium-fabric.jar", mod_names)
        self.assertIn("optifine.jar", mod_names)

    def test_loader_with_dll_scores_higher_than_alone(self):
        d1 = self.root / "a"
        d1.mkdir()
        (d1 / "Loader.exe").write_bytes(b"x")
        r1 = ScanResult()
        scan_tree(d1, self.db, r1)
        s1 = compute_score(r1.findings)

        d2 = self.root / "b"
        d2.mkdir()
        (d2 / "Loader.exe").write_bytes(b"x")
        (d2 / "akcel.dll").write_bytes(b"x")
        r2 = ScanResult()
        scan_tree(d2, self.db, r2)
        s2 = compute_score(r2.findings)

        self.assertGreater(s2, s1)
        self.assertGreaterEqual(s2, 90)  # Akcel DLL сигнатура + Loader пара

    def test_jvm_flag_in_launcher_profile(self):
        mc = self.root / ".minecraft"
        mc.mkdir(parents=True)
        (mc / "launcher_profiles.json").write_text(
            json.dumps({"profiles": {"x": {"javaArgs": "-Xmx2G -noverify"}}}),
            encoding="utf-8",
        )
        result = ScanResult()
        scan_minecraft_dir(mc, self.db, result)
        self.assertTrue(any(f.category == "jvm" for f in result.findings))

    def test_spoofer_and_report(self):
        d = self.root / "Downloads"
        d.mkdir()
        (d / "Nemezida_Spoofer.exe").write_bytes(b"x" * 10)
        (d / "notes.txt").write_text("hello", encoding="utf-8")

        result = ScanResult()
        scan_tree(d, self.db, result)
        report = build_report("TestPlayer", result, self.db.version)

        self.assertGreaterEqual(report["score"], 60)
        self.assertIn("Spoofer", report["verdict"] + json.dumps(report["findings"], ensure_ascii=False))

        out_json = self.root / "r.json"
        out_html = self.root / "r.html"
        write_json(report, out_json)
        write_html(report, out_html)
        data = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(data["player"], "TestPlayer")
        self.assertIn("TestPlayer", out_html.read_text(encoding="utf-8"))

    def test_clean_folder_scores_zero(self):
        d = self.root / "clean"
        d.mkdir()
        (d / "readme.txt").write_text("hi", encoding="utf-8")
        result = ScanResult()
        scan_tree(d, self.db, result)
        self.assertEqual(compute_score(result.findings), 0)


if __name__ == "__main__":
    unittest.main()
