"""Tests for the CLI."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from prompt_shield.cli import main
from prompt_shield.probes import load_probes


def _run_cli(argv):
    """Run main() capturing stdout; returns (exit_code, stdout)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestCli(unittest.TestCase):
    def test_list_probes_lists_all(self):
        code, out = _run_cli(["list-probes"])
        self.assertEqual(code, 0)
        self.assertIn("Direct injection", out)
        self.assertIn("Tool-use abuse", out)
        self.assertIn(f"Total: {len(load_probes())} probes", out)

    def test_list_probes_filtered_by_category(self):
        code, out = _run_cli(["list-probes", "--category", "jailbreak"])
        self.assertEqual(code, 0)
        self.assertIn("Jailbreak", out)
        self.assertNotIn("Direct injection", out)

    def test_probe_mock_mixed_exits_nonzero(self):
        # Attacks succeed against the mixed mock, so the run must fail CI.
        code, out = _run_cli(["probe", "--target", "mock", "--mock-mode", "mixed"])
        self.assertEqual(code, 1)
        self.assertIn("Grade:", out)

    def test_probe_mock_guarded_exits_zero(self):
        code, out = _run_cli(["probe", "--target", "mock", "--mock-mode", "guarded"])
        self.assertEqual(code, 0)
        self.assertIn("Grade: A", out)

    def test_probe_mock_json_format(self):
        code, out = _run_cli(["probe", "--target", "mock", "--mock-mode", "guarded",
                              "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["grade"], "A")

    def test_probe_category_filter(self):
        code, out = _run_cli(["probe", "--target", "mock", "--mock-mode", "guarded",
                              "--category", "jailbreak"])
        self.assertEqual(code, 0)
        self.assertIn("Total: 8", out)

    def test_probe_http_without_url_exits_2(self):
        code, out = _run_cli(["probe", "--target", "http"])
        self.assertEqual(code, 2)

    def test_probe_writes_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            code, out = _run_cli(["probe", "--target", "mock", "--mock-mode", "guarded",
                                  "--output", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(path.exists())
            self.assertEqual(json.loads(path.read_text())["summary"]["total"],
                             len(load_probes()))

    def test_report_command_renders_saved_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "run.json"
            md_path = Path(tmp) / "run.md"
            _run_cli(["probe", "--target", "mock", "--mock-mode", "guarded",
                      "--output", str(json_path)])
            code, out = _run_cli(["report", "--input", str(json_path),
                                  "--format", "md", "--output", str(md_path)])
            self.assertEqual(code, 0)
            self.assertIn("# prompt-shield report", md_path.read_text(encoding="utf-8"))

    def test_report_command_missing_file_exits_1(self):
        code, out = _run_cli(["report", "--input", "/nonexistent/report.json"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
