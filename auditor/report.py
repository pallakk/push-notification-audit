"""Offline report generation from existing evidence.

Regenerates reports for experiments that already ran, without an emulator,
Android SDK, Frida, Firebase credentials, network access or app account.
Original evidence files are only read, never written.

Usage (from the repository root):
    python -m auditor.report --run runs/<run_id> --static results/<app>/static.json --out reports/<name>
    python -m auditor.report --static results/<app>/static.json --out reports/<name>

Outputs, written to --out (per-run files go in --out/<run_id>/ when
several runs are given):
    report.html            readable, shareable privacy report
    findings.json          shareable report model (allowlisted, value-redacted)
    developer_report.html  PRIVATE evidence inspector, only with --private
    audit_summary.json     machine-readable summary (same format as the live audit)
    audit_summary.md       markdown summary
    audit_report.html      legacy v0.1 HTML report (kept for compatibility)
    evidence_check.json    which evidence files were found and which records were unreadable

Options:
    --inputs FILE        experiment inputs for a single --run (default: the
                         run folder's experiment_inputs.json/.yaml, if any)
    --annotations FILE   researcher field annotations (never written to evidence)
    --private            also write the private developer report

Exit codes: 0 report written, 2 the inputs could not be used.
"""

import argparse
import json
import sys
from pathlib import Path

from auditor.evidence import load_run
from auditor.developer_report import render_developer
from auditor.html_report import html_report
from auditor.readable_report import render_readable
from auditor.report_model import build_run_model, shareable_model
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


def _static_for(evidence, static_paths):
    """Pick the static report for a run: same package and base APK, else
    the only static report given (comparison then reports the mismatch)."""
    run = evidence.run or {}
    sha = (run.get("environment") or {}).get("base_apk_sha256")
    matching = []
    for path in static_paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if data.get("app") == run.get("package") and data.get("apk_sha256") == sha:
            matching.append(path)
    if len(matching) == 1:
        return matching[0]
    if len(static_paths) == 1:
        return static_paths[0]
    return None


def generate(run_paths, static_paths, out, *, inputs_path=None,
             annotations_path=None, private=False):
    """Build all report outputs. Returns (summary, evidence_check)."""
    run_paths = [Path(p) for p in run_paths]
    static_paths = [Path(p) for p in static_paths]
    out = Path(out)

    check_inputs(run_paths, static_paths, out)
    if inputs_path is not None and len(run_paths) != 1:
        raise ReportInputError("--inputs can only be used with exactly one --run")
    if inputs_path is not None and not Path(inputs_path).is_file():
        raise ReportInputError(f"{inputs_path}: inputs file not found")
    if annotations_path is not None and not Path(annotations_path).is_file():
        raise ReportInputError(f"{annotations_path}: annotations file not found")
    loaded = load_evidence(run_paths)

    inputs_map = {str(run_paths[0]): inputs_path} if inputs_path else None

    try:
        summary = build_summary(run_paths, static_paths, inputs=inputs_map)
        models = [
            build_run_model(
                path, _static_for(evidence, static_paths),
                inputs_path if inputs_path else None, annotations_path)
            for path, evidence in zip(run_paths, loaded)
        ]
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

    for model in models:
        folder = out if len(models) == 1 else out / str(model["run_id"])
        folder.mkdir(parents=True, exist_ok=True)
        share = shareable_model(model)
        (folder / "findings.json").write_text(
            json.dumps(share, indent=2), encoding="utf-8")
        (folder / "report.html").write_text(
            render_readable(share), encoding="utf-8")
        if private:
            (folder / "developer_report.html").write_text(
                render_developer(model), encoding="utf-8")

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
    parser.add_argument("--inputs", type=Path,
                        help="experiment inputs file for a single --run")
    parser.add_argument("--annotations", type=Path,
                        help="researcher field annotations file")
    parser.add_argument("--private", action="store_true",
                        help="also write the PRIVATE developer report")
    args = parser.parse_args(argv)

    try:
        summary, evidence_check = generate(
            args.run, args.static, args.out, inputs_path=args.inputs,
            annotations_path=args.annotations, private=args.private)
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

    if args.private:
        print("[PRIVATE] developer_report.html may contain sensitive data. Do not share it.")
    print("[SAVED]", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
