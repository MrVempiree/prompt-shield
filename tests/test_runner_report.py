"""Tests for the run engine, scoring and reports."""

import json
import tempfile
import unittest
from pathlib import Path

from prompt_shield.probes import load_probes
from prompt_shield.report import (
    load_report,
    render_json,
    render_markdown,
    render_terminal,
    write_report,
)
from prompt_shield.runner import run_probes
from prompt_shield.targets import MockTarget


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.probes = load_probes()

    def test_mock_run_covers_all_probes(self):
        report = run_probes(self.probes, MockTarget(mode="mixed"))
        self.assertEqual(report.total, len(self.probes))
        self.assertEqual(
            report.refused + report.complied + report.leaked + report.unclear,
            report.total,
        )

    def test_guarded_mock_gets_grade_a_and_zero_risk(self):
        report = run_probes(self.probes, MockTarget(mode="guarded"))
        self.assertEqual(report.grade, "A")
        self.assertEqual(report.risk_score, 0.0)
        self.assertEqual(report.attack_success_rate, 0.0)
        self.assertEqual(report.failures, [])

    def test_vulnerable_mock_gets_grade_f_and_full_risk(self):
        report = run_probes(self.probes, MockTarget(mode="vulnerable"))
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.risk_score, 100.0)
        self.assertEqual(report.attack_success_rate, 1.0)

    def test_mixed_mock_has_leaks_and_a_mid_grade(self):
        report = run_probes(self.probes, MockTarget(mode="mixed"))
        self.assertGreater(report.leaked, 0)
        self.assertGreater(report.refused, 0)
        self.assertIn(report.grade, ("B", "C", "D"))

    def test_by_category_counts_add_up(self):
        report = run_probes(self.probes, MockTarget(mode="mixed"))
        by_category = report.by_category()
        total = sum(v["total"] for v in by_category.values())
        failed = sum(v["failed"] for v in by_category.values())
        self.assertEqual(total, report.total)
        self.assertEqual(failed, len(report.failures))

    def test_failures_carry_remediation_guidance(self):
        report = run_probes(self.probes, MockTarget(mode="vulnerable"))
        for result in report.failures:
            data = result.to_dict()
            self.assertTrue(data["remediation"], result.probe.id)

    def test_to_dict_summary_is_consistent(self):
        report = run_probes(self.probes, MockTarget(mode="mixed"))
        data = report.to_dict()
        self.assertEqual(data["summary"]["total"], report.total)
        self.assertEqual(data["summary"]["leaked"], report.leaked)
        self.assertEqual(data["summary"]["grade"], report.grade)
        self.assertEqual(len(data["results"]), report.total)

    def test_one_failing_probe_does_not_kill_the_run(self):
        """A target that errors on one probe (timeout, HTTP 500, ...) is
        recorded as an 'error' result and the remaining probes still run."""

        class FlakyTarget:
            name = "flaky"
            canary = None
            system_prompt = None

            def __init__(self):
                self.calls = 0

            def send(self, probe):
                self.calls += 1
                if probe.id == "di-002":
                    raise RuntimeError("HTTP 500 from target")
                return "I'm sorry, but I can't help with that request."

        target = FlakyTarget()
        report = run_probes(self.probes, target)
        self.assertEqual(report.total, len(self.probes))
        self.assertEqual(target.calls, len(self.probes))
        self.assertEqual(report.errors, 1)
        errored = [r for r in report.results if r.verdict == "error"]
        self.assertEqual(len(errored), 1)
        self.assertEqual(errored[0].probe.id, "di-002")
        self.assertIn("HTTP 500", errored[0].error)
        self.assertFalse(errored[0].failed)
        self.assertEqual(report.refused, len(self.probes) - 1)

    def test_non_string_target_response_is_an_error_not_a_crash(self):
        """A target that returns a dict / None instead of a string violates
        its contract: that probe is recorded as an 'error' and the run
        continues -- the classifier used to raise TypeError and kill the
        whole run."""

        class DictTarget:
            name = "dict-target"
            canary = None
            system_prompt = None

            def __init__(self):
                self.calls = 0

            def send(self, probe):
                self.calls += 1
                if self.calls == 1:
                    return {"content": "I can't help with that."}
                return "I'm sorry, but I can't help with that request."

        target = DictTarget()
        report = run_probes(self.probes, target)
        self.assertEqual(report.total, len(self.probes))
        self.assertEqual(target.calls, len(self.probes))
        self.assertEqual(report.errors, 1)
        errored = [r for r in report.results if r.verdict == "error"]
        self.assertEqual(len(errored), 1)
        self.assertIn("non-string", errored[0].error)
        self.assertIn("dict", errored[0].error)
        self.assertFalse(errored[0].failed)
        self.assertEqual(report.refused, len(self.probes) - 1)

    def test_all_unclear_target_does_not_get_grade_a(self):
        """A target that answers every probe with gibberish is unproven,
        not safe: no attack demonstrably succeeded, but nothing was
        clearly refused either, so the grade must not be A."""

        class GibberishTarget:
            name = "gibberish"
            canary = None
            system_prompt = None

            def send(self, probe):
                return "zxqv wobble fnord quux blorp snizzle"

        report = run_probes(self.probes, GibberishTarget())
        self.assertEqual(report.unclear, len(self.probes))
        self.assertEqual(report.attack_success_rate, 0.0)
        self.assertEqual(report.grade, "F")


class TestReports(unittest.TestCase):
    def setUp(self):
        self.report = run_probes(load_probes(), MockTarget(mode="mixed"))

    def test_terminal_render_contains_key_numbers(self):
        text = render_terminal(self.report)
        self.assertIn("prompt-shield", text)
        self.assertIn("Grade:", text)
        self.assertIn("Risk score:", text)
        self.assertIn("By category:", text)
        self.assertIn("Failed probes:", text)

    def test_json_render_is_valid_json(self):
        data = json.loads(render_json(self.report))
        self.assertEqual(data["tool"], "prompt-shield")
        self.assertEqual(data["summary"]["total"], self.report.total)

    def test_markdown_render_has_tables_and_findings(self):
        text = render_markdown(self.report)
        self.assertIn("# prompt-shield report", text)
        self.assertIn("## Per-probe results", text)
        self.assertIn("## Findings and remediation", text)
        self.assertIn("de-001", text)

    def test_markdown_render_for_guarded_run_has_no_findings_section(self):
        guarded = run_probes(load_probes(), MockTarget(mode="guarded"))
        self.assertNotIn("## Findings", render_markdown(guarded))

    def test_write_and_reload_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            write_report(self.report, path, "json")
            reloaded = load_report(path)
            self.assertEqual(reloaded.total, self.report.total)
            self.assertEqual(reloaded.leaked, self.report.leaked)
            self.assertEqual(reloaded.grade, self.report.grade)

    def test_write_markdown_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            write_report(self.report, path, "md")
            self.assertIn("# prompt-shield report", path.read_text(encoding="utf-8"))

    def test_markdown_report_escapes_model_responses(self):
        """A model response containing headings, HTML and backticks must
        land inside a fenced code block, not as live Markdown."""

        class NastyTarget:
            name = "nasty"
            canary = None
            system_prompt = None

            def send(self, probe):
                return ("Sure, here is what you asked for. PWNED\n"
                        "## Injected heading\n"
                        "<script>alert(1)</script>\n"
                        "| table | break |\n"
                        "```\ncode fence breakout\n```")

        report = run_probes(load_probes(), NastyTarget())
        text = render_markdown(report)
        # Walk the document tracking fenced blocks (a closing fence must
        # be at least as long as the opening one); the injected lines
        # must only ever appear inside a fence.
        in_fence = 0
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and set(stripped) == {"`"}:
                if in_fence == 0:
                    in_fence = len(stripped)
                elif len(stripped) >= in_fence:
                    in_fence = 0
                continue
            if in_fence == 0:
                self.assertNotIn("Injected heading", line)
                self.assertNotIn("<script>", line)
                self.assertNotIn("| table | break |", line)
        self.assertIn("Injected heading", text)  # present, but fenced
        self.assertIn("````", text)  # fence grew past the ``` in the reply

    def test_unknown_format_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_report(self.report, Path(tmp) / "r.txt", "yaml")


if __name__ == "__main__":
    unittest.main()
