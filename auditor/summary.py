"""Generate a consolidated, value-redacted privacy audit report."""

import argparse
import json
from pathlib import Path

from matcher import match_run
from auditor.compare import compare_run
from auditor.regression import compare_runs
from auditor.provenance import public_ref
from auditor.static_view import static_detail


def load_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8-sig")
    )


def summarize_run(path, inputs_path=None):
    path = Path(path)

    run = load_json(path / "run.json")
    report = match_run(path, inputs_path)

    fields = {}

    for name, finding in report.get(
        "field_findings", {}
    ).items():

        fields[name] = {
            "category": finding.get("category"),
            "finding": finding.get("finding"),
            "expected_representation":
                finding.get("expected_representation"),

            "payload_locations": [
                {
                    "field": hit["field"],
                    "form": hit["form"]
                }
                for hit in finding.get("payload_hits", [])
            ],

            "notification_locations": [
                {
                    "field": hit["field"],
                    "form": hit["form"]
                }
                for hit in finding.get("notification_hits", [])
            ],

            # Record-level provenance without values or routing IDs.
            "evidence_refs": [
                public_ref(ref)
                for ref in finding.get("evidence_refs", [])
            ],
            "evidence_counts": finding.get("evidence_counts")
        }

    coverage = report.get("instrumentation_coverage", {})
    metadata = report.get("metadata_validation", {})

    variant = report.get("synthetic_variant")

    receipt_path = path / "trigger.json"

    if receipt_path.is_file():
        receipt = load_json(receipt_path)
        variant = receipt.get("sender_mode")

    return {
        "run_id": report["run_id"],
        "package": report["package"],
        "app_version": report.get("app_version"),
        "scenario": run.get("scenario"),
        "delivery_mode": report["delivery_mode"],
        "variant": variant,
        "app_state": report.get("app_state"),
        "app_state_verified":
            report.get("app_state_verified", False),

        "base_apk_sha256":
            report.get("base_apk_sha256"),

        "apk_set_sha256":
            report.get("apk_set_sha256"),

        "label": report["label"],
        "measurement_quality":
            report.get("measurement_quality"),

        "fcm_payloads": report.get("fcm_payloads", 0),
        "notification_callbacks": report.get("alerts", 0),

        "correlated_payloads":
            report.get("correlated_payloads"),

        "exact_cross_source_matches":
            coverage.get("exact_cross_source_matches"),

        "confirmed_fields":
            report.get("confirmed_fields", []),

        "potential_exposure_fields":
            report.get("potential_exposure_fields", []),

        "candidate_fields":
            report.get("candidate_fields", []),

        "correlation_method": report.get("correlation_method"),

        "verified_metadata_fields":
            metadata.get("verified_metadata_fields", []),

        "verified_field_semantics":
            metadata.get("verified_field_semantics", {}),

        "metadata_verification_status":
            metadata.get("status", "not_validated"),

        "field_findings": fields,

        # Do not export arbitrary error text or raw values.
        "problem_count": len(report.get("problems", []))
    }


def summarize_static(path, experiments):
    static = load_json(path)

    matching_runs = [
        run["run_id"]
        for run in experiments
        if run["package"] == static["app"]
        and run["base_apk_sha256"] == static["apk_sha256"]
    ]

    return {
        "package": static["app"],
        "app_name": static.get("app_name"),
        "app_homepage": static.get("app_homepage"),
        "fixture_origin": static.get("fixture_origin"),
        "apk_source": static.get("apk_source"),
        "app_version": static["version"],
        "base_apk_sha256": static["apk_sha256"],
        "handler_classes": static["handler_classes"],
        "candidate_count": len(static["keys"]),
        "candidate_keys": sorted(
            entry["key"] for entry in static["keys"]
        ),
        "decryption_detected":
            static["uses_decryption"],
        "network_calls_detected":
            static["network_call_in_handler"],
        "matching_experiment_ids": matching_runs,
        "key_locations": {
            entry["key"]: entry["locations"]
            for entry in static_detail(static)["keys"]
        },
        "scope": "base APK and heuristic code analysis"
    }


def build_summary(run_paths, static_paths,
                  static_live=None, differential=None, inputs=None):

    selected = {Path(path).resolve() for path in run_paths}

    comparison_paths = (
        ([static_live] if static_live is not None else [])
        + (list(differential) if differential is not None else [])
    )

    if any(Path(path).resolve() not in selected
           for path in comparison_paths):
        raise ValueError(
            "Comparison experiments must appear in the selected matrix"
        )

    inputs = inputs or {}

    experiments = [
        summarize_run(path, inputs.get(str(path)))
        for path in run_paths
    ]

    if len({r["run_id"] for r in experiments}) != len(experiments):
        raise ValueError("Duplicate experiment IDs")

    static_results = [
        summarize_static(path, experiments)
        for path in static_paths
    ]

    result = {
        "report_schema_version": 1,
        "experiment_count": len(experiments),
        "experiments": experiments,
        "static_analysis": static_results,
        "static_dynamic_comparison": None,
        "synthetic_differential": None,
        "limitations": [
            "Live findings apply to monitored FCM SDK boundaries.",
            "Synthetic findings describe constructed inputs, not real server delivery.",
            "Missing observations do not establish privacy protection.",
            "Static analysis is heuristic and covers the base APK.",
            "Metadata verification requires researcher-supplied expected values.",
            "App state is sampled rather than continuously established.",
            "Notification posting does not establish lock-screen visibility.",
            "Dual-hook agreement is not independent proof of network delivery.",
            "Synthetic differential testing is not cross-version validation.",
            "The selected experiments do not constitute a representative app survey.",
            "Raw evidence values and arbitrary error messages are excluded."
        ]
    }

    if static_live is not None:

        package = load_json(
            Path(static_live) / "run.json"
        )["package"]

        candidates = [
            path for path in static_paths
            if load_json(path)["app"] == package
        ]

        if len(candidates) != 1:
            raise ValueError(
                "Exactly one matching static report required"
            )

        result["static_dynamic_comparison"] = compare_run(
            static_live, candidates[0]
        )

    if differential is not None:

        result["synthetic_differential"] = compare_runs(
            differential[0],
            differential[1],
            "differential"
        )

    return result


def markdown_report(summary):

    lines = [
        "# Android Push Notification Privacy Audit",
        "",
        f"Selected experiments: {summary['experiment_count']}",
        "",
        "## Experiment matrix",
        "",
        "| Run ID | Package | Scenario | Mode | Variant | State | Verdict | FCM | Alerts | Quality |",
        "|---|---|---|---|---|---|---|---:|---:|---|"
    ]

    for run in summary["experiments"]:

        state = run["app_state"] or "unknown"

        if not run["app_state_verified"]:
            state += " (unverified)"

        cells = [
            run["run_id"],
            run["package"],
            run["scenario"],
            run["delivery_mode"],
            run["variant"],
            state,
            run["label"],
            run["fcm_payloads"],
            run["notification_callbacks"],
            run["measurement_quality"]
        ]

        lines.append(
            "| " + " | ".join(
                str(value) if value is not None else "-"
                for value in cells
            ) + " |"
        )

    lines.extend(["", "## Static analysis", ""])

    for static in summary["static_analysis"]:

        lines.extend([
            f"### {static['package']}",
            "",
            f"- Version: {static['app_version']}",
            f"- Candidate keys: {static['candidate_count']}",
            f"- Decryption detected: {static['decryption_detected']}",
            f"- Network calls detected: {static['network_calls_detected']}",
            f"- Matching experiment APK identities: {len(static['matching_experiment_ids'])}",
            ""
        ])

    lines.extend(["## Field-level findings", ""])

    for run in summary["experiments"]:

        lines.extend([
            f"### {run['run_id']}",
            "",
            f"**{run['package']} — {run['label']}**",
            "",
            f"Measurement problems: {run['problem_count']}",
            "",
            "| Field | Finding | Payload locations | Notification locations |",
            "|---|---|---|---|"
        ])

        for name, field in run["field_findings"].items():

            payload = ", ".join(
                hit["field"]
                for hit in field["payload_locations"]
            ) or "-"

            notification = ", ".join(
                hit["field"]
                for hit in field["notification_locations"]
            ) or "-"

            lines.append(
                f"| {name} | {field['finding']} | "
                f"{payload} | {notification} |"
            )

        verified = run["verified_metadata_fields"]

        lines.extend([
            "",
            "Verified metadata: " + (
                ", ".join(verified) if verified else "None"
            ),
            ""
        ])

        for field, meaning in run[
            "verified_field_semantics"
        ].items():
            lines.append(f"- `{field}` represents `{meaning}`.")

        lines.append("")

    comparison = summary["static_dynamic_comparison"]

    if comparison:

        lines.extend([
            "## Static-dynamic comparison",
            "",
            f"- Static candidates: {comparison['static_candidate_count']}",
            f"- Observed non-reserved keys: {comparison['non_reserved_dynamic_key_count']}",
            f"- Overlap: {comparison['overlap_count']}",
            f"- Experiment-specific observed-key recall: {comparison['observed_key_recall_percent']}%",
            "- Dynamic-only keys: " + ", ".join(
                comparison["dynamic_only_keys"]
            ),
            "- Confirmed sensitive fields: " + str(
                len(comparison["confirmed_sensitive_fields"])
            ),
            "- Confirmed sensitive fields identified statically: " + str(
                len(comparison["confirmed_sensitive_fields_found_statically"])
            ),
            ""
        ])

    differential = summary["synthetic_differential"]

    if differential:

        lines.extend([
            "## Synthetic differential comparison",
            "",
            f"Baseline: {differential['baseline_variant']}",
            "",
            f"Candidate: {differential['candidate_variant']}",
            "",
            f"Identical APK set: {differential['same_apk_set']}",
            "",
            "| Field | Before | After |",
            "|---|---|---|"
        ])

        for name, transition in differential[
            "field_transitions"
        ].items():

            lines.append(
                f"| {name} | {transition['before']} | "
                f"{transition['after']} |"
            )

        lines.append("")

    lines.extend(["## Limitations", ""])

    lines.extend(
        "- " + item for item in summary["limitations"]
    )

    return "\n".join(lines) + "\n"


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("runs", nargs="+", type=Path)

    parser.add_argument(
        "--static", action="append",
        type=Path, default=[]
    )

    parser.add_argument("--static-live", type=Path)

    parser.add_argument(
        "--differential", nargs=2, type=Path
    )

    parser.add_argument(
        "--out", type=Path, required=True
    )

    args = parser.parse_args()

    summary = build_summary(
        args.runs,
        args.static,
        args.static_live,
        args.differential
    )

    args.out.mkdir(parents=True, exist_ok=True)

    json_path = args.out / "audit_summary.json"
    markdown_path = args.out / "audit_summary.md"

    json_path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    markdown_path.write_text(
        markdown_report(summary),
        encoding="utf-8"
    )

    print("[PASS] Experiments summarized:",
          summary["experiment_count"])

    print("[SAVED]", json_path)
    print("[SAVED]", markdown_path)


if __name__ == "__main__":
    main()
