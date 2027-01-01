import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prover_check import gui as gui_module
from prover_check.models import ScanResult
from prover_check.scanners import (
    discover_mc_dirs,
    parse_ps_process_csv,
    scan_launcher_dir,
)
from prover_check.service import ScanRequest, run_scan
from prover_check.signatures import SignatureDB

DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "signatures.json"


class TestLauncherDir(unittest.TestCase):
    def setUp(self):
        self.db = SignatureDB.load(DB_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _build_fake_rustme(self) -> Path:
        """Структура как у пользователя: .../RustMeLauncher/current/..."""
        current = self.root / "RustMeLauncher" / "current"
        client = current / "client"
        (client / "mods").mkdir(parents=True)
        (current / "runtime" / "jre" / "bin").mkdir(parents=True)
        (current / "runtime" / "libraries").mkdir(parents=True)

        (current / "RustMeLauncher.exe").write_bytes(b"MZ fake launcher")
        (current / "Loader.exe").write_bytes(b"MZ")
        (current / "akcel.dll").write_bytes(b"MZ")

        with zipfile.ZipFile(client / "mods" / "Hex_Client.jar", "w") as zf:
            zf.writestr("hex/Main.class", b"x")
        with zipfile.ZipFile(client / "mods" / "sodium.jar", "w") as zf:
            zf.writestr("sodium/Main.class", b"x")
        (client / "launcher_profiles.json").write_text(
            json.dumps({"profiles": {"Nick": {"javaArgs": "-Xmx2G -noverify"}}}),
            encoding="utf-8")
        (current / "runtime" / "libraries" / "akcel_hidden.jar").write_bytes(b"junk")
        return current

    def test_discover_and_scan(self):
        current = self._build_fake_rustme()
        found = discover_mc_dirs(current)
        self.assertEqual([str(p) for p in found], [str(current / "client")])

        result = ScanResult()
        scan_launcher_dir(current, self.db, result)

        names = {f.name for f in result.findings}
        joined = " ".join(names)
        self.assertIn("Hex Client", joined, names)
        self.assertIn("Akcel", joined, names)
        self.assertTrue(any(f.category == "jvm" for f in result.findings))
        # Википедия структуры снята, runtime виден в карте, но его jar не сканировался
        structure_names = {e["name"] for e in result.inventory["launcher_structure"]}
        self.assertTrue(any("runtime" in n for n in structure_names))
        self.assertIn(str(current / "client"), result.inventory["launcher_mc_dirs"])
        self.assertFalse(any("akcel_hidden" in (f.path or "") for f in result.findings))
        # Моды клиента учтены один раз (без дублей из общего прохода)
        mod_names = [m["name"] for m in result.inventory["mods"]]
        self.assertEqual(mod_names.count("Hex_Client.jar"), 1)

    def test_service_launcher_dirs(self):
        current = self._build_fake_rustme()
        report, result = run_scan(
            ScanRequest(use_defaults=False, launcher_dirs=[str(current)],
                        include_processes=False, include_artifacts=False),
            db=self.db)
        self.assertGreaterEqual(report["score"], 85)
        self.assertTrue(result.inventory["launcher_mc_dirs"])


class TestProcessFallbackAndRelaunch(unittest.TestCase):
    def test_parse_ps_csv(self):
        text = (
            '"Name","ProcessId","ExecutablePath","CommandLine"\n'
            '"java.exe","4242","C:\\\\Java\\\\bin\\\\java.exe",'
            '"java.exe -Xmx2G -javaagent:C:\\\\x.jar -jar client.jar"\n'
            '"chrome.exe","100","","chrome.exe"\n'
        )
        rows = parse_ps_process_csv(text)
        self.assertEqual(len(rows), 2)
        self.assertIn("-javaagent:", rows[0]["cmdline"])
        self.assertEqual(rows[0]["pid"], "4242")

    def test_build_relaunch_command(self):
        exe, params = gui_module.build_relaunch_command([])
        self.assertEqual(exe, sys.executable)
        self.assertIn(gui_module.ELEVATED_MARKER, params)


if __name__ == "__main__":
    unittest.main()
