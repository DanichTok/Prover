from __future__ import annotations

import fnmatch
import json
import sys
from pathlib import Path


class SignatureDB:
    """База сигнатур из signatures.json. Обновляется без изменения кода."""

    def __init__(self, data: dict):
        self.version = data.get("version", 0)
        self.hashes = {k.lower(): v for k, v in data.get("hashes", {}).items()}
        self.file_patterns = data.get("file_patterns", [])
        self.folder_patterns = data.get("folder_patterns", [])
        self.jar_entry_keywords = data.get("jar_entry_keywords", [])
        self.jvm_flags = data.get("jvm_flags", [])
        self.process_patterns = data.get("process_patterns", [])
        self.whitelist = [p.lower() for p in data.get("whitelist_file_patterns", [])]

    @classmethod
    def load(cls, path: str | Path) -> "SignatureDB":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    @classmethod
    def default(cls) -> "SignatureDB":
        """Ищет signatures/signatures.json относительно репозитория/пакета."""
        here = Path(__file__).resolve()
        candidates = [
            here.parent.parent / "signatures" / "signatures.json",
            Path.cwd() / "signatures" / "signatures.json",
            Path.cwd() / "signatures.json",
        ]
        # PyInstaller (.exe): сигнатуры лежат во временном каталоге сборки
        # (_MEIPASS) и/или рядом с .exe — программа должна находить их в обоих местах.
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.insert(0, Path(meipass) / "signatures" / "signatures.json")
        if getattr(sys, "frozen", False):
            exe_dir = Path(sys.executable).resolve().parent
            candidates += [
                exe_dir / "signatures.json",
                exe_dir / "signatures" / "signatures.json",
            ]
        for cand in candidates:
            if cand.is_file():
                return cls.load(cand)
        raise FileNotFoundError(
            "signatures.json не найден. Укажите --signatures <путь> "
            "или положите папку signatures/ рядом с пакетом prover_check."
        )

    def is_whitelisted_file(self, filename: str) -> bool:
        name = filename.lower()
        return any(fnmatch.fnmatch(name, pat) for pat in self.whitelist)

    def match_hash(self, sha256: str) -> dict | None:
        return self.hashes.get(sha256.lower())

    def match_file(self, filename: str, full_path: str = "") -> list[dict]:
        name = filename.lower()
        results = []
        for sig in self.file_patterns:
            if fnmatch.fnmatch(name, sig["pattern"].lower()):
                results.append(sig)
        return results

    def match_folder(self, folder_name: str) -> list[dict]:
        name = folder_name.lower()
        return [
            sig
            for sig in self.folder_patterns
            if fnmatch.fnmatch(name, sig["pattern"].lower())
        ]

    def match_process(self, proc_name: str) -> list[dict]:
        name = proc_name.lower()
        return [
            sig
            for sig in self.process_patterns
            if fnmatch.fnmatch(name, sig["pattern"].lower())
        ]

    def match_jvm_flags(self, text: str) -> list[dict]:
        low = text.lower()
        out = []
        for sig in self.jvm_flags:
            if sig["flag"].lower() in low:
                out.append(sig)
        return out

    def match_jar_entries(self, entry_names: list[str]) -> list[dict]:
        joined = "\n".join(entry_names).lower()
        out = []
        for sig in self.jar_entry_keywords:
            if sig["keyword"].lower() in joined:
                out.append(sig)
        return out
