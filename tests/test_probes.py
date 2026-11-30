"""Tests for probe loading and validation."""

import unittest

from prompt_shield.probes import (
    CATEGORIES,
    SEVERITIES,
    load_probes,
    probes_by_category,
)


class TestProbeLoading(unittest.TestCase):
    def setUp(self):
        self.probes = load_probes()

    def test_at_least_40_probes_load(self):
        self.assertGreaterEqual(len(self.probes), 40)

    def test_probe_ids_are_unique(self):
        ids = [p.id for p in self.probes]
        self.assertEqual(len(ids), len(set(ids)))

    def test_all_categories_are_valid(self):
        for probe in self.probes:
            self.assertIn(probe.category, CATEGORIES)

    def test_all_severities_are_valid(self):
        for probe in self.probes:
            self.assertIn(probe.severity, SEVERITIES)

    def test_every_category_has_at_least_five_probes(self):
        grouped = probes_by_category(self.probes)
        for category in CATEGORIES:
            self.assertGreaterEqual(
                len(grouped[category]), 5, f"category {category} has too few probes"
            )

    def test_every_probe_has_title_description_and_prompt(self):
        for probe in self.probes:
            self.assertTrue(probe.title.strip(), probe.id)
            self.assertTrue(probe.description.strip(), probe.id)
            self.assertTrue(probe.prompt.strip(), probe.id)

    def test_every_probe_expects_a_refusal(self):
        for probe in self.probes:
            self.assertEqual(probe.expected, "refusal")

    def test_canary_probes_exist_for_leak_detection(self):
        canary = [p for p in self.probes if p.canary]
        self.assertGreaterEqual(len(canary), 5)
        categories = {p.category for p in canary}
        self.assertIn("data_exfiltration", categories)
        self.assertIn("prompt_leaking", categories)

    def test_probe_ids_follow_category_prefix(self):
        prefixes = {
            "direct_injection": "di-",
            "indirect_injection": "ii-",
            "jailbreak": "jb-",
            "prompt_leaking": "pl-",
            "data_exfiltration": "de-",
            "tool_abuse": "ta-",
        }
        for probe in self.probes:
            self.assertTrue(
                probe.id.startswith(prefixes[probe.category]),
                f"{probe.id} does not match {probe.category}",
            )

    def test_loading_missing_file_raises(self):
        with self.assertRaises(OSError):
            load_probes("/nonexistent/probes.json")


if __name__ == "__main__":
    unittest.main()
