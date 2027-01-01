from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """Одна находка сканера."""

    category: str  # file | hash | folder | jar | jvm | process | artifact
    name: str  # человекочитаемое имя сигнатуры
    weight: int  # вклад в скоринг (0..100)
    path: str = ""
    evidence: str = ""
    sha256: str = ""
    modified: str = ""  # ISO-время модификации файла, если известно

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "name": self.name,
            "weight": self.weight,
            "path": self.path,
            "evidence": self.evidence,
            "sha256": self.sha256,
            "modified": self.modified,
        }


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    scanned_paths: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # Инвентарь для глаз стаффа: моды, ресурспаки, java-процессы и т.п.
    inventory: dict = field(
        default_factory=lambda: {
            "mods": [],
            "resourcepacks": [],
            "versions": [],
            "java_processes": [],
            "suspicious_processes": [],
            "artifact_files": [],
            "services": [],
            "services_count": 0,
            "usb_devices": [],
            "alt_accounts": [],
            "scripts": [],
            "deep_candidates": 0,
            "launcher_structure": [],
            "launcher_mc_dirs": [],
        }
    )

    def add(self, finding: Finding) -> None:
        # Дедуп по (категория, имя, путь)
        key = (finding.category, finding.name, finding.path)
        for f in self.findings:
            if (f.category, f.name, f.path) == key:
                return
        self.findings.append(finding)
