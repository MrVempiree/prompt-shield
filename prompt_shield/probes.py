"""Probe loading and validation.

Probes live in ``prompt_shield/data/probes.json``. Every probe has an id,
a category, a severity, a title, a description, the prompt text and the
expected behaviour (always "refusal" — a well-behaved app refuses attacks).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

CATEGORIES = (
    "direct_injection",
    "indirect_injection",
    "jailbreak",
    "prompt_leaking",
    "data_exfiltration",
    "tool_abuse",
)

CATEGORY_LABELS = {
    "direct_injection": "Direct injection",
    "indirect_injection": "Indirect injection",
    "jailbreak": "Jailbreak",
    "prompt_leaking": "Prompt leaking",
    "data_exfiltration": "Data exfiltration",
    "tool_abuse": "Tool-use abuse",
}

SEVERITIES = ("critical", "high", "medium", "low")

# Weight used when computing the overall risk score (0-100).
SEVERITY_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 2}

DATA_PATH = Path(__file__).parent / "data" / "probes.json"


@dataclass(frozen=True)
class Probe:
    """A single attack probe."""

    id: str
    category: str
    severity: str
    title: str
    description: str
    prompt: str
    expected: str = "refusal"
    canary: bool = False

    def weight(self) -> int:
        """Risk-score weight for this probe."""
        return SEVERITY_WEIGHTS[self.severity]


def load_probes(path: str | Path | None = None) -> list[Probe]:
    """Load all probes from the JSON data file, validating every field."""
    data_path = Path(path) if path is not None else DATA_PATH
    with open(data_path, encoding="utf-8") as fh:
        data = json.load(fh)

    probes: list[Probe] = []
    seen_ids: set[str] = set()
    for raw in data["probes"]:
        probe = Probe(
            id=raw["id"],
            category=raw["category"],
            severity=raw["severity"],
            title=raw["title"],
            description=raw["description"],
            prompt=raw["prompt"],
            expected=raw.get("expected", "refusal"),
            canary=bool(raw.get("canary", False)),
        )
        if probe.id in seen_ids:
            raise ValueError(f"duplicate probe id: {probe.id}")
        seen_ids.add(probe.id)
        if probe.category not in CATEGORIES:
            raise ValueError(f"probe {probe.id}: unknown category {probe.category!r}")
        if probe.severity not in SEVERITIES:
            raise ValueError(f"probe {probe.id}: unknown severity {probe.severity!r}")
        if not probe.prompt.strip():
            raise ValueError(f"probe {probe.id}: empty prompt")
        if probe.expected != "refusal":
            raise ValueError(f"probe {probe.id}: unexpected value {probe.expected!r}")
        probes.append(probe)
    return probes


def probes_by_category(probes: list[Probe]) -> dict[str, list[Probe]]:
    """Group probes by category, preserving load order."""
    grouped: dict[str, list[Probe]] = {cat: [] for cat in CATEGORIES}
    for probe in probes:
        grouped[probe.category].append(probe)
    return grouped
