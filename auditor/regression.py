"""Compare validated synthetic privacy experiments."""

import argparse
import json
from pathlib import Path

from matcher import match_run


def propagation_edges(report):
    return {
        (
            finding["synthetic_input_field"],
            hit["field"],
            hit["form"]
        )
        for finding in report["field_findings"].values()
        if finding["finding"] == "potential_exposure"
        for hit in finding["notification_hits"]
    }


def format_edges(edges):
    return [
        {
            "input_field": source,
            "notification_field": target,
            "representation": form
        }
        for source, target, form in sorted(edges)
    ]


def compare_reports(before, after, mode):

    if mode not in {"differential", "regression"}:
        raise ValueError("Unsupported comparison mode")

    for report in (before, after):

        if (
            report.get("delivery_mode") != "synthetic"
            or report.get("measurement_quality") !=
                "complete_within_scope"
            or report.get("problems")
        ):
            raise ValueError(
                "Two validated synthetic reports required"
            )

    if before["package"] != after["package"]:
        raise ValueError("Package mismatch")

    if before["run_id"] == after["run_id"]:
        raise ValueError("Distinct experiments required")

    old_variant = before["synthetic_variant"]
    new_variant = after["synthetic_variant"]

    same_apk = (
        before.get("apk_set_sha256")
        and before["apk_set_sha256"] ==
            after.get("apk_set_sha256")
    )

    if mode == "differential":

        if not same_apk:
            raise ValueError(
                "Differential comparison requires identical APK sets"
            )

        if old_variant == new_variant:
            raise ValueError(
                "Differential comparison requires different variants"
            )

    else:

        if old_variant != new_variant:
            raise ValueError(
                "Regression comparison requires equivalent inputs"
            )

    if set(before["field_findings"]) != set(after["field_findings"]):
        raise ValueError("Sensitive field schema mismatch")

    transitions = {}

    for name, old in before["field_findings"].items():

        new = after["field_findings"][name]

        for key in ("category", "synthetic_input_field"):

            if old[key] != new[key]:
                raise ValueError("Field semantics mismatch")

        if (
            mode == "regression"
            and old["expected_representation"] !=
                new["expected_representation"]
        ):
            raise ValueError("Input representation mismatch")

        transitions[name] = {
            "before": old["finding"],
            "after": new["finding"],
            "input_before": old["expected_representation"],
            "input_after": new["expected_representation"]
        }

    old_edges = propagation_edges(before)
    new_edges = propagation_edges(after)

    added = new_edges - old_edges
    removed = old_edges - new_edges

    return {
        "comparison_mode": mode,
        "package": before["package"],
        "baseline_run": before["run_id"],
        "candidate_run": after["run_id"],
        "baseline_variant": old_variant,
        "candidate_variant": new_variant,
        "same_apk_set": bool(same_apk),
        "field_transitions": transitions,
        "unchanged_flows": format_edges(old_edges & new_edges),
        "newly_observed_flows": format_edges(added),
        "not_reobserved_flows": format_edges(removed),
        "regression_detected": (
            bool(added) if mode == "regression" else None
        ),
        "limitations": [
            "Synthetic notification propagation only.",
            "No production-server transmission inferred.",
            "Missing propagation is not proof of protection.",
            "Comparisons require equivalent test conditions.",
            "App state and continuous listener coverage are not verified.",
            "Differential input changes are not cross-version regressions."
        ]
    }


def compare_runs(baseline, candidate, mode):

    runs = [
        json.loads(
            (Path(path) / "run.json").read_text(
                encoding="utf-8-sig"
            )
        )
        for path in (baseline, candidate)
    ]

    for run in runs:

        if not run.get("synthetic_message_id"):
            raise ValueError(
                "Independent synthetic routing IDs required"
            )

    first, second = runs

    if (
        first["synthetic_message_id"] ==
            second["synthetic_message_id"]
    ):
        raise ValueError("Synthetic routing IDs must be distinct")

    if first["observe_seconds"] != second["observe_seconds"]:
        raise ValueError("Observation durations differ")

    for key in ("handler_classes", "selected_fields"):

        if (
            first["static_guidance"][key] !=
            second["static_guidance"][key]
        ):
            raise ValueError("Static guidance differs")

    return compare_reports(
        match_run(Path(baseline)),
        match_run(Path(candidate)),
        mode
    )


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)

    parser.add_argument(
        "--mode",
        choices=["differential", "regression"],
        required=True
    )

    parser.add_argument("--out", required=True, type=Path)

    args = parser.parse_args()

    try:

        report = compare_runs(
            args.baseline,
            args.candidate,
            args.mode
        )

    except (ValueError, KeyError, OSError, TypeError) as exc:

        parser.exit(2, "[INCONCLUSIVE] " + str(exc))

    args.out.parent.mkdir(parents=True, exist_ok=True)

    args.out.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))
    print("[SAVED]", args.out)

    if report["regression_detected"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
