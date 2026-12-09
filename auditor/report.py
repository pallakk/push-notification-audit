"""Offline report generation from existing evidence.

Regenerates reports for experiments that already ran, without an emulator,
Android SDK, Frida, Firebase credentials, network access or app account.
Original evidence files are only read, never written.

Usage (from the repository root):
    python -m auditor.report --run runs/<run_id> --static results/<app>/static.json --out reports/<name>
    python -m auditor.report --static results/<app>/static.json --out reports/<name>

Outputs, written to --out:
    audit_summary.json   machine-readable summary (same format as the live audit)
    audit_summary.md     markdown summary
    audit_report.html    HTML report
    evidence_check.json  which evidence files were found and which records were unreadable

Exit codes: 0 report written, 2 the inputs could not be used.
"""

import argparse
import json
import sys
from pathlib import Path

from auditor.evidence import load_run
from auditor.html_report import html_report
from auditor.summary import build_summary, markdown_report


EVIDENCE_CHECK_SCHEMA_VERSION = 1


class ReportInputError(Exception):
    """The supplied evidence cannot be turned into a report."""


def _inside(child, parent):
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def check_inputs(run_paths, static_paths, out):
    if not run_paths and not static_paths:
        raise ReportInputError("Provide at least one --run or --static input")

    out = out.resolve()
    errors = []

    for path in run_paths:
        resolved = path.resolve()

        if _inside(out, resolved) or _inside(resolved, out):
            errors.append(
                f"{path}: --out must be outside the run folder so evidence is never overwritten"
            )

    for path in static_paths:
        if not path.is_file():
            errors.append(f"{path}: static report not found")
        elif _inside(path.resolve(), out):
            errors.append(f"{path}: --out must not contain the static input")

    if errors:
        raise ReportInputError("\n".join(errors))


def load_evidence(run_paths):
    """Validate every run folder before any output is produced."""
    loaded = [load_run(path) for path in run_paths]

    unusable = [
        f"{evidence.run_dir}: run.json is missing or unreadable"
        for evidence in loaded
        if not isinstance(evidence.run, dict)
    ]

    if unusable:
        raise ReportInputError("\n".join(unusable))

    return loaded


def generate(run_paths, static_paths, out):
    """Build all report outputs. Returns the summary dictionary."""
    run_paths = [Path(p) for p in run_paths]
    static_paths = [Path(p) for p in static_paths]
    out = Path(out)

    check_inputs(run_paths, static_paths, out)
    loaded = load_evidence(run_paths)

    try:
        summary = build_summary(run_paths, static_paths)
    except (KeyError, ValueError, TypeError) as exc:
        raise ReportInputError(f"Evidence could not be summarized: {exc}") from exc

    # The HTML report shows planted test values only for a single run.
    run_metadata = loaded[0].run if len(loaded) == 1 else None

    evidence_check = {
        "evidence_check_schema_version": EVIDENCE_CHECK_SCHEMA_VERSION,
        "runs": [evidence.summary() for evidence in loaded],
        "static_inputs": [path.name for path in static_paths],
    }

    out.mkdir(parents=True, exist_ok=True)

    (out / "audit_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    (out / "audit_summary.md").write_text(
        markdown_report(summary), encoding="utf-8"
    )
    (out / "audit_report.html").write_text(
        html_report(summary, run_metadata), encoding="utf-8"
    )
    (out / "evidence_check.json").write_text(
        json.dumps(evidence_check, indent=2), encoding="utf-8"
    )

    return summary, evidence_check


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--run", action="append", type=Path, default=[],
                        help="run folder (repeatable)")
    parser.add_argument("--static", action="append", type=Path, default=[],
                        help="static.json from analyzer.py (repeatable)")
    parser.add_argument("--out", type=Path, required=True,
                        help="output folder")
    args = parser.parse_args(argv)

    try:
        summary, evidence_check = generate(args.run, args.static, args.out)
    except ReportInputError as exc:
        print("[ERROR] " + str(exc).replace("\n", "\n[ERROR] "), file=sys.stderr)
        return 2

    for run in summary["experiments"]:
        print(f"[VERDICT] {run['run_id']}: {run['label']} "
              f"(quality: {run.get('measurement_quality')})")

    for run in evidence_check["runs"]:
        for issue in run["issues"]:
            where = issue["source_file"]
            if issue["line_number"] is not None:
                where += f" line {issue['line_number']}"
            print(f"[EVIDENCE] {run['run_dir']}: {where}: {issue['message']}")

    print("[SAVED]", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
