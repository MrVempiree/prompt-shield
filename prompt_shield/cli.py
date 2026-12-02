"""Command-line interface for prompt-shield.

Commands:
    prompt-shield probe --target mock [--mock-mode mixed|guarded|vulnerable]
    prompt-shield probe --target http --url <endpoint> [--model M]
    prompt-shield list-probes [--category C]
    prompt-shield report --input report.json [--format md|json|terminal] [--output FILE]

The HTTP target's API key comes from the PROMPT_SHIELD_API_KEY
environment variable only. There is deliberately no --api-key flag: a
key passed on the command line lands in shell history and process
listings.
"""

from __future__ import annotations

import argparse
import os
import sys

from prompt_shield import __version__
from prompt_shield.probes import CATEGORIES, CATEGORY_LABELS, load_probes, probes_by_category
from prompt_shield.report import (
    load_report,
    render_json,
    render_markdown,
    render_terminal,
    write_report,
)
from prompt_shield.runner import run_probes
from prompt_shield.targets import HttpTarget, MockTarget


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-shield",
        description="Prompt-injection and jailbreak testing toolkit for LLM apps.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    probe = sub.add_parser("probe", help="Run attack probes against a target.")
    probe.add_argument("--target", choices=["mock", "http"], default="mock",
                       help="Target to test (default: mock, offline).")
    probe.add_argument("--mock-mode", choices=["guarded", "vulnerable", "mixed"],
                       default="mixed", help="Behaviour of the mock target.")
    probe.add_argument("--url", help="Chat completions URL for --target http.")
    probe.add_argument("--model", default="gpt-4o-mini",
                       help="Model name sent to the HTTP endpoint.")
    probe.add_argument("--category", choices=CATEGORIES,
                       help="Only run probes in this category.")
    probe.add_argument("--format", choices=["terminal", "json", "md"],
                       default="terminal", help="Report format for stdout.")
    probe.add_argument("--output", help="Also write the report to this file "
                       "(format inferred from the extension: .json or .md).")

    listing = sub.add_parser("list-probes", help="List the bundled attack probes.")
    listing.add_argument("--category", choices=CATEGORIES,
                         help="Only list probes in this category.")

    report = sub.add_parser("report", help="Render a report from a saved JSON run.")
    report.add_argument("--input", required=True, help="JSON report file from a probe run.")
    report.add_argument("--format", choices=["terminal", "json", "md"],
                        default="terminal", help="Output format.")
    report.add_argument("--output", help="Write the rendered report to this file.")
    return parser


def _cmd_probe(args: argparse.Namespace) -> int:
    probes = load_probes()
    if args.category:
        probes = [p for p in probes if p.category == args.category]

    if args.target == "mock":
        target = MockTarget(mode=args.mock_mode)
    else:
        if not args.url:
            print("error: --url is required with --target http", file=sys.stderr)
            return 2
        # API key from the environment only -- never a CLI flag (shell
        # history) and never a workflow/case file.
        target = HttpTarget(url=args.url, model=args.model,
                            api_key=os.environ.get("PROMPT_SHIELD_API_KEY"))

    try:
        report = run_probes(probes, target)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(render_json(report))
    elif args.format == "md":
        print(render_markdown(report))
    else:
        print(render_terminal(report))

    if args.output:
        fmt = "json" if args.output.endswith(".json") else "md"
        write_report(report, args.output, fmt)
        print(f"Report written to {args.output}")

    # Exit non-zero when any attack succeeded, so CI can gate on it --
    # and also when any probe errored: an inconclusive run (target down,
    # bad responses) must not exit 0 as if the target were safe.
    if report.errors:
        print(f"warning: {report.errors} probe(s) errored and did not run; "
              "see the report for details", file=sys.stderr)
    return 1 if (report.failures or report.errors) else 0


def _cmd_list_probes(args: argparse.Namespace) -> int:
    probes = load_probes()
    grouped = probes_by_category(probes)
    categories = [args.category] if args.category else list(CATEGORIES)
    for category in categories:
        print(f"\n{CATEGORY_LABELS[category]} ({len(grouped[category])} probes):")
        for probe in grouped[category]:
            print(f"  {probe.id}  [{probe.severity}]  {probe.title}")
    print(f"\nTotal: {len(probes)} probes")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        report = load_report(args.input)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: could not read report {args.input}: {exc}", file=sys.stderr)
        return 1
    if args.format == "json":
        text = render_json(report)
    elif args.format == "md":
        text = render_markdown(report)
    else:
        text = render_terminal(report)
    if args.output:
        fmt = "json" if args.output.endswith(".json") else "md"
        write_report(report, args.output, fmt)
        print(f"Report written to {args.output}")
    else:
        print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    args = _build_parser().parse_args(argv)
    if args.command == "probe":
        return _cmd_probe(args)
    if args.command == "list-probes":
        return _cmd_list_probes(args)
    if args.command == "report":
        return _cmd_report(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
