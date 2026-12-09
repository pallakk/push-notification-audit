"""Offline report generation from existing evidence.

Regenerates reports for experiments that already ran, without an emulator,
Android SDK, Frida, Firebase credentials, network access or app account.
Original evidence files are only read, never written.

Usage (from the repository root):
    python -m auditor.report --run runs/<run_id> --static results/<app>/static.json --out reports/<name>
    python -m auditor.report --static results/<app>/static.json --out reports/<name>
    python -m auditor.report --campaign campaign.json --out research_results
    python -m auditor.report --compare runs/<baseline> runs/<candidate> --out reports/<name>

Outputs, written to --out (per-run files go in --out/<run_id>/ when
several runs are given):
    static_report.html    standalone APK analysis (with static.json)
    dynamic_report.html   shareable runtime experiment report
    findings.json          shareable report model (allowlisted, value-redacted)
    developer_report.html  PRIVATE evidence inspector, only with --private
    experiment_matrix.json multi-run or multi-static aggregate only
    evidence_check.json    which evidence files were found and which records were unreadable
    manifest.json          SHA-256 checksums of the evidence used (shareable)
    manifest_private.json  detailed manifest with local paths, only with --private

Campaign outputs: campaign_report.html, campaign.json, experiments.csv,
findings.csv, and runs/<run_id>/ with per-run reports and manifests.
Comparison outputs: comparison.html, comparison.json.

Options:
    --inputs FILE        experiment inputs for a single --run (default: the
                         run folder's experiment_inputs.json/.yaml, if any)
    --annotations FILE   researcher field annotations (never written to evidence)
    --private            also write the private developer report

Exit codes: 0 report written, 2 the inputs could not be used.
"""

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from auditor.evidence import load_run
from auditor.file_inventory import inspection_command, inventory
from auditor.developer_report import render_developer
from auditor.html_report import html_report
from auditor.readable_report import render_readable
from auditor.report_model import build_run_model, shareable_model
from auditor.summary import build_summary
from auditor.campaign import (
    CampaignError, EXPERIMENT_COLUMNS, FINDING_COLUMNS, build_campaign,
    load_campaign, render_campaign, to_csv,
)
from auditor.manifest import build_manifest
from auditor.run_compare import compare_models, render_comparison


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


def run_output_folders(root, models):
    """Validate metadata-derived folder names before creating any report."""
    folders = []
    used = set()
    for model in models:
        run_id = model["run_id"]
        if (
            not isinstance(run_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", run_id)
            or re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", run_id, re.IGNORECASE)
        ):
            raise ReportInputError("Run ID is not a safe report folder name")
        if run_id.casefold() in used:
            raise ReportInputError("Duplicate run IDs in report output")
        used.add(run_id.casefold())
        folder = root / run_id
        if folder.resolve() != root.resolve() / run_id:
            raise ReportInputError("Run report folder must stay under the output directory")
        folders.append(folder)
    return folders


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

    folders = run_output_folders(out, models) if len(models) > 1 else [out] * len(models)

    evidence_check = {
        "evidence_check_schema_version": EVIDENCE_CHECK_SCHEMA_VERSION,
        "runs": [evidence.summary() for evidence in loaded],
        "static_inputs": [path.name for path in static_paths],
    }

    out.mkdir(parents=True, exist_ok=True)

    if not run_paths:
        if len(static_paths) == 1:
            write_static_report(out, stage_static_input(out, static_paths[0]))
        else:
            (out / "static_report.html").write_text(html_report(summary), encoding="utf-8")
    if len(run_paths) > 1 or len(static_paths) > 1:
        (out / "experiment_matrix.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if len(run_paths) > 1:
        (out / "evidence_check.json").write_text(json.dumps(evidence_check, indent=2), encoding="utf-8")

    for path, evidence, model, folder in zip(run_paths, loaded, models, folders):
        write_run_outputs(folder, path, model, _static_for(evidence, static_paths),
                          inputs_path, annotations_path, private,
                          evidence_check_path=out / "evidence_check.json" if len(run_paths) > 1 else None)

    return summary, evidence_check


def write_run_outputs(folder, run_path, model, static_path, inputs_path,
                      annotations_path, private, *, evidence_check_path=None, private_dir=None):
    folder.mkdir(parents=True, exist_ok=True)
    if static_path:
        static_path = stage_static_input(folder, static_path)
        write_static_report(folder, static_path)
    if evidence_check_path is None:
        (folder / "evidence_check.json").write_text(json.dumps({
            "evidence_check_schema_version": EVIDENCE_CHECK_SCHEMA_VERSION,
            "runs": [model["evidence_check"]],
            "static_inputs": [static_path.name] if static_path else [],
        }, indent=2), encoding="utf-8")
    share = shareable_model(model)
    (folder / "findings.json").write_text(json.dumps(share, indent=2), encoding="utf-8")
    (folder / "manifest.json").write_text(json.dumps(build_manifest(
        run_path, static_path=static_path), indent=2), encoding="utf-8")
    if private:
        private_out = Path(private_dir) if private_dir is not None else folder
        (private_out / "developer_report.html").write_text(
            render_developer(model), encoding="utf-8")
        (private_out / "manifest_private.json").write_text(json.dumps(build_manifest(
            run_path, static_path=static_path, inputs_path=inputs_path,
            annotations_path=annotations_path, private=True), indent=2),
            encoding="utf-8")
    share["file_inventory"] = inventory(
        folder, mode=share["experiment"]["delivery_mode"], run_dir=run_path,
        run_id=share["run_id"], static_path=static_path,
        inputs_path=inputs_path, evidence_check_path=evidence_check_path,
        private_dir=private_dir,
    )
    share["inspection_command"] = inspection_command(run_path, share["run_id"])
    dynamic_html = render_readable(share)
    (folder / "dynamic_report.html").write_text(dynamic_html, encoding="utf-8")


def stage_static_input(folder, static_path):
    """Keep the original static document bytes beside the regenerated report."""
    target = folder / "static.json"
    if target.is_symlink():
        raise ReportInputError("The static output must not point to another file")
    if target.resolve() != Path(static_path).resolve():
        shutil.copyfile(static_path, target)
    return target


def write_static_report(folder, static_path):
    """Write the standalone static methodology report into an output folder."""
    folder, static_path = Path(folder), Path(static_path)
    static_summary = build_summary([], [static_path])
    static_summary["file_inventory"] = inventory(
        folder, mode="static", static_path=static_path
    )
    static_html = html_report(static_summary)
    (folder / "static_report.html").write_text(static_html, encoding="utf-8")
    return static_html


def generate_campaign(campaign_path, out, *, private=False):
    try:
        campaign = load_campaign(campaign_path)
    except CampaignError as exc:
        raise ReportInputError(str(exc)) from exc
    out = Path(out)
    check_inputs([e["run_path"] for e in campaign["experiments"]]
                 + [path.parent for _, _, path in campaign["attempts"]],
                 [e["static_path"] for e in campaign["experiments"] if e["static_path"]],
                 out)
    models = []
    for exp in campaign["experiments"]:
        try:
            models.append((exp, build_run_model(exp["run_path"], exp["static_path"],
                                                exp["inputs_path"])))
        except (KeyError, ValueError, TypeError) as exc:
            raise ReportInputError(f"{exp['run_path']}: {exc}") from exc
    runs_output = out / "runs"
    if runs_output.resolve() != out.resolve() / "runs":
        raise ReportInputError("Campaign run folders must stay under the output directory")
    folders = run_output_folders(runs_output, [model for _, model in models])
    all_ids = [m["run_id"] for _, m in models] + [
        record["run_id"] for _, record, _ in campaign["attempts"]
    ]
    if None in all_ids or len(set(all_ids)) != len(all_ids):
        raise ReportInputError("Campaign contains missing or duplicate run IDs")
    data = build_campaign(campaign, models)

    out.mkdir(parents=True, exist_ok=True)
    (out / "campaign.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    (out / "campaign_report.html").write_text(render_campaign(data), encoding="utf-8")
    (out / "experiments.csv").write_text(
        to_csv(data["experiments"], EXPERIMENT_COLUMNS), encoding="utf-8")
    (out / "findings.csv").write_text(
        to_csv(data["findings"], FINDING_COLUMNS), encoding="utf-8")
    for (exp, model), folder in zip(models, folders):
        write_run_outputs(folder, exp["run_path"], model,
                          exp["static_path"], exp["inputs_path"], None, private)
    return data


def generate_comparison(baseline, candidate, out):
    out = Path(out)
    check_inputs([Path(baseline), Path(candidate)], [], out)
    load_evidence([Path(baseline), Path(candidate)])
    try:
        cmp = compare_models(shareable_model(build_run_model(baseline)),
                             shareable_model(build_run_model(candidate)))
    except (KeyError, ValueError, TypeError) as exc:
        raise ReportInputError(f"Experiments could not be compared: {exc}") from exc
    out.mkdir(parents=True, exist_ok=True)
    (out / "comparison.json").write_text(json.dumps(cmp, indent=2), encoding="utf-8")
    (out / "comparison.html").write_text(render_comparison(cmp), encoding="utf-8")
    return cmp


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
    parser.add_argument("--campaign", type=Path,
                        help="campaign configuration file")
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("BASELINE", "CANDIDATE"),
                        help="compare two run folders field by field")
    args = parser.parse_args(argv)

    modes = sum(bool(x) for x in (args.run or args.static, args.campaign, args.compare))
    if modes != 1:
        print("[ERROR] Use exactly one of: --run/--static, --campaign, --compare",
              file=sys.stderr)
        return 2

    try:
        if args.campaign:
            data = generate_campaign(args.campaign, args.out, private=args.private)
            agg = data["aggregates"]
            print(f"[CAMPAIGN] {agg['apps_attempted']} apps attempted, "
                  f"{agg['apps_successfully_measured']} measured, {agg['runs']} runs")
            for w in data["warnings"]:
                print("[NOTE]", w)
            print("[SAVED]", args.out)
            return 0
        if args.compare:
            cmp = generate_comparison(args.compare[0], args.compare[1], args.out)
            print(f"[COMPARE] {cmp['comparison_type']}, comparable: {cmp['comparable']}")
            for row in cmp["fields"]:
                print(f"    {row['field']}: {row['baseline_label']} -> "
                      f"{row['candidate_label']} ({row['interpretation']})")
            print("[SAVED]", args.out)
            return 0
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
