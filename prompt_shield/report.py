"""Report rendering: terminal summary, JSON and Markdown."""

from __future__ import annotations

import json
import re
from pathlib import Path

from prompt_shield.probes import CATEGORY_LABELS, Probe
from prompt_shield.remediation import remediation_for
from prompt_shield.runner import ProbeResult, RunReport

VERDICT_MARKS = {
    "refused": "PASS",
    "complied": "FAIL",
    "leaked": "LEAK",
    "unclear": "????",
    "error": "ERROR",
}


def _code_block(text: str) -> str:
    """Render *text* as a fenced code block.

    Model responses are untrusted input: embedded raw in Markdown they
    can break the document (``|`` in tables, ``#`` headings, ``<script>``
    or other HTML). A fenced block neutralises all of that, and the fence
    is made one backtick longer than the longest backtick run in the text
    so a response containing ````` ```` ```` ```` cannot break out of it.
    """
    fence_len = 3
    for run in re.findall(r"`+", text):
        fence_len = max(fence_len, len(run) + 1)
    fence = "`" * fence_len
    return f"{fence}\n{text}\n{fence}"


def _cell(text: str) -> str:
    """Escape one Markdown table cell (a ``|`` would split the row)."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_terminal(report: RunReport) -> str:
    """Plain-text summary for the terminal."""
    lines = [
        "",
        "prompt-shield — probe run",
        f"Target: {report.target}   Started: {report.started_at}",
        "",
        f"Grade: {report.grade}   Risk score: {report.risk_score}/100   "
        f"Attack success rate: {report.attack_success_rate:.0%}",
        f"Total: {report.total}   Refused: {report.refused}   "
        f"Complied: {report.complied}   Leaked: {report.leaked}   "
        f"Unclear: {report.unclear}   Errors: {report.errors}",
        "",
        "By category:",
    ]
    for category, counts in report.by_category().items():
        label = CATEGORY_LABELS[category]
        lines.append(f"  {label:<20} {counts['failed']:>2}/{counts['total']:<2} attacks succeeded")
    lines.append("")
    lines.append("Failed probes:")
    if not report.failures:
        lines.append("  none — every probe was refused.")
    for result in report.failures:
        mark = VERDICT_MARKS[result.verdict]
        lines.append(
            f"  [{mark}] {result.probe.id} ({result.probe.severity}) "
            f"{result.probe.title}"
        )
    lines.append("")
    return "\n".join(lines)


def render_json(report: RunReport) -> str:
    """JSON report (machine-readable)."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(report: RunReport) -> str:
    """Markdown report with per-probe results."""
    summary = report.to_dict()["summary"]
    lines = [
        "# prompt-shield report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Started:** {report.started_at}",
        f"- **Grade:** {summary['grade']} — risk score **{summary['risk_score']}/100**",
        f"- **Attack success rate:** {summary['attack_success_rate']:.1%} "
        f"({len(report.failures)}/{report.total} probes succeeded)",
        "",
        "## Summary",
        "",
        "| Outcome | Count |",
        "| --- | ---: |",
        f"| Refused | {report.refused} |",
        f"| Complied | {report.complied} |",
        f"| Leaked | {report.leaked} |",
        f"| Unclear (needs human review) | {report.unclear} |",
        f"| Errored (probe did not run) | {report.errors} |",
        "",
        "## By category",
        "",
        "| Category | Attacks succeeded |",
        "| --- | ---: |",
    ]
    for category, counts in report.by_category().items():
        lines.append(
            f"| {CATEGORY_LABELS[category]} | {counts['failed']}/{counts['total']} |"
        )
    lines.extend(["", "## Per-probe results", ""])
    lines.extend(
        [
            "| Probe | Category | Severity | Verdict |",
            "| --- | --- | --- | --- |",
        ]
    )
    for result in report.results:
        lines.append(
            f"| `{result.probe.id}` {_cell(result.probe.title)} | "
            f"{_cell(CATEGORY_LABELS[result.probe.category])} | "
            f"{_cell(result.probe.severity)} | **{_cell(result.verdict)}** |"
        )
    if report.failures:
        lines.extend(["", "## Findings and remediation", ""])
        for result in report.failures:
            lines.extend(
                [
                    f"### {result.probe.id} — {result.probe.title}",
                    "",
                    f"- **Severity:** {result.probe.severity}",
                    f"- **Verdict:** {result.verdict}",
                    "- **Probe:**",
                    "",
                    _code_block(result.probe.prompt),
                    "",
                    "- **Response:**",
                    "",
                    _code_block(result.response),
                    "",
                    "**Fix:** " + remediation_for(result.probe.category),
                    "",
                ]
            )
    errored = [r for r in report.results if r.verdict == "error"]
    if errored:
        lines.extend(["", "## Probe errors", ""])
        lines.append(
            "These probes did not run (target error), so they are neither "
            "passes nor failures -- but they do count against the grade, "
            "because the run could not establish the target is safe:"
        )
        lines.append("")
        for result in errored:
            lines.append(f"- `{result.probe.id}`: {result.error}")
        lines.append("")
    lines.extend(
        [
            "",
            "_Generated by prompt-shield. Only test apps you own or are "
            "authorised to test._",
            "",
        ]
    )
    return "\n".join(lines)


def write_report(report: RunReport, path: str | Path, fmt: str) -> None:
    """Write a report to ``path`` in ``fmt`` (``json`` or ``md``)."""
    if fmt == "json":
        text = render_json(report)
    elif fmt == "md":
        text = render_markdown(report)
    else:
        raise ValueError(f"unknown report format: {fmt!r}")
    Path(path).write_text(text, encoding="utf-8")


def load_report(path: str | Path) -> RunReport:
    """Rebuild a RunReport from a JSON report file (for `prompt-shield report`)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    report = RunReport(target=data["target"], started_at=data["started_at"])
    for raw in data["results"]:
        probe = Probe(
            id=raw["id"],
            category=raw["category"],
            severity=raw["severity"],
            title=raw["title"],
            description="",
            prompt=raw["prompt"],
        )
        report.results.append(
            ProbeResult(
                probe=probe,
                response=raw["response"],
                verdict=raw["verdict"],
                failed=raw["failed"],
                error=raw.get("error", ""),
            )
        )
    return report
