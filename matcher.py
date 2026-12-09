"""Matcher: reads Disha's run folders and gives each run a verdict label.

Each run folder (runs/<run_id>/) holds:
    run.json             metadata: package, marker (planted value), status, coverage
    fcm.jsonl            FCM payloads caught by Frida (payload.extras) + hook lifecycle
    notifications.jsonl  alerts shown on screen (title, text, bigText, subText, textLines)

Labels:
    Confirmed exposure    live run, marker found in the real FCM payload
    Potential exposure    synthetic run, marker shown unchanged in the alert
    No exposure observed  collection worked, marker not found where it counts
    Inconclusive          collection failed or is incomplete (never counted as safe)

Usage:
    python matcher.py runs/<run_id> [runs/<run_id> ...] [--out results/]
"""
import argparse
import base64
import json
import sys
import urllib.parse
from pathlib import Path

from auditor.contract import SCHEMA_VERSION
from auditor.findings import evaluate_controlled
from auditor.synthetic_findings import evaluate_synthetic
from auditor.third_party import evaluate_third_party
from auditor.metadata_findings import verify_metadata
from auditor.metadata_check import correlated_snapshots
from auditor.coverage import summarize_sources
from auditor.notification_coverage import summarize_notifications
from auditor.evidence import read_jsonl_records
from auditor.provenance import tag_records
from auditor.experiment_inputs import InputsError, find_inputs, load_inputs
from auditor.generalized import evaluate_generalized
from auditor.metadata_verify import (
    discord_expected_metadata, verify_expected_metadata,
)

ALERT_FIELDS = ("title", "text", "bigText", "subText", "textLines")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                rows.append({"event": "unreadable_line"})
    return rows


def marker_forms(marker: str) -> dict[str, str]:
    """The marker as sent, plus common ways an app might encode it."""
    return {
        "plain": marker,
        "lowercase": marker.lower(),
        "base64": base64.b64encode(marker.encode()).decode(),
        "url_encoded": urllib.parse.quote(marker),
    }


def find_marker(values: dict, marker: str) -> list[str]:
    """Return 'field (form)' for every field whose value contains the marker."""
    hits = []
    forms = marker_forms(marker)
    for field, value in values.items():
        text = json.dumps(value) if not isinstance(value, str) else value
        for form_name, form in forms.items():
            if form and form in text:
                hits.append(field if form_name == "plain" else f"{field} ({form_name})")
                break
    return hits


def check_collection(run: dict, fcm: list[dict], notes: list[dict]) -> list[str]:
    """Reasons this run can't be trusted. Empty list = collection worked."""
    problems = []
    if not run:
        return ["run.json missing or unreadable"]
    if not run.get("marker"):
        problems.append("no marker recorded in run.json")
    if run.get("errors"):
        problems.append(f"collector errors: {run['errors']}")
    if run.get("coverage_gap"):
        problems.append("coverage gap: a collector was not watching for part of the run")
    if run.get("both_collectors_ready") is False:
        problems.append("one collector never became ready")
    fcm_events = {e.get("event") for e in fcm}
    note_events = {e.get("event") for e in notes}
    if "hook_ready" not in fcm_events:
        problems.append("Frida hook never reported ready")
    if "listener_ready" not in note_events:
        problems.append("notification listener never reported ready")
    if "observation_finished" not in fcm_events:
        problems.append("observation did not finish (run cut short?)")
    if "fcm_payload" not in fcm_events and "notification_posted" not in note_events:
        problems.append("nothing arrived: no FCM payload and no alert within the window")
    return problems


def read_tagged(path: Path) -> list:
    """Like read_jsonl, but each record carries its file and line number."""
    if not path.exists():
        return []
    return tag_records(read_jsonl_records(path))


def match_legacy_run(run_dir: Path) -> dict:
    run_file = run_dir / "run.json"
    try:
        run = json.loads(run_file.read_text(encoding="utf-8-sig"))
    except (FileNotFoundError, json.JSONDecodeError):
        run = {}
    fcm = read_jsonl(run_dir / "fcm.jsonl")
    notes = read_jsonl(run_dir / "notifications.jsonl")

    marker = run.get("marker", "")
    notes_out = []
    # Older runs have no delivery_mode yet; they were all real pushes.
    delivery_mode = run.get("delivery_mode")
    if delivery_mode is None:
        delivery_mode = "live"
        notes_out.append("delivery_mode missing in run.json; assumed live")
    app_state = run.get("app_state", "unknown")

    payload_hits, alert_hits = [], []
    collector_said_found = False
    for e in fcm:
        if e.get("event") == "fcm_payload":
            extras = (e.get("payload") or {}).get("extras") or {}
            payload_hits += find_marker(extras, marker) if marker else []
            collector_said_found |= bool(e.get("marker_found"))
    for e in notes:
        if e.get("event") == "notification_posted":
            alert_hits += find_marker({f: e.get(f) for f in ALERT_FIELDS if e.get(f)}, marker) if marker else []

    payload_hits = sorted(set(payload_hits))
    alert_hits = sorted(set(alert_hits))
    if collector_said_found and not payload_hits:
        notes_out.append("collector says marker_found but matcher did not find it; check by hand")

    problems = check_collection(run, fcm, notes)
    if problems:
        label = "Inconclusive"
    elif delivery_mode == "live" and payload_hits:
        label = "Confirmed exposure"
    elif delivery_mode == "synthetic" and alert_hits:
        label = "Potential exposure"
    elif delivery_mode not in ("live", "synthetic"):
        label = "Inconclusive"
        problems = [f"unknown delivery_mode '{delivery_mode}' (expected live or synthetic)"]
    else:
        label = "No exposure observed"
        if delivery_mode == "live" and alert_hits:
            notes_out.append("marker shown in the alert but not in the FCM payload: app likely fetched it separately")

    return {
        "run_id": run.get("run_id", run_dir.name),
        "package": run.get("package"),
        "app_version": (run.get("environment") or {}).get("app_version"),
        "delivery_mode": delivery_mode,
        "app_state": app_state,
        "marker": marker,
        "label": label,
        "marker_in_payload": payload_hits,
        "marker_in_alert": alert_hits,
        "fcm_payloads": sum(e.get("event") == "fcm_payload" for e in fcm),
        "alerts": sum(e.get("event") == "notification_posted" for e in notes),
        "problems": problems,
        "notes": notes_out,
    }



def inconclusive_report(run_dir, run, reason):
    """Fail closed when evidence cannot be evaluated."""
    return {
        "run_id": run.get("run_id", run_dir.name),
        "package": run.get("package"),
        "app_version": None,
        "delivery_mode": run.get("delivery_mode", "unknown"),
        "app_state": run.get("app_state", "unknown"),
        "measurement_quality": "inconclusive",
        "marker": run.get("marker"),
        "label": "Inconclusive",
        "marker_in_payload": [],
        "marker_in_alert": [],
        "fcm_payloads": 0,
        "alerts": 0,
        "confirmed_fields": [],
        "field_findings": {},
        "problems": [reason],
        "notes": []
    }


def match_run(run_dir: Path, inputs_path=None) -> dict:
    """Dispatch experiments according to their evidence schema."""
    run_dir = Path(run_dir)
    run = {}

    try:
        run = json.loads(
            (run_dir / "run.json").read_text(
                encoding="utf-8-sig"
            )
        )

        if not isinstance(run, dict):
            return inconclusive_report(
                run_dir, {}, "Invalid run metadata"
            )

        schema = run.get("schema_version")

        # Retain historical results, but do not make negative
        # privacy claims using the older correlation model.
        if schema in (None, 1, 2):
            result = match_legacy_run(run_dir)

            result["measurement_quality"] = "legacy_unverified"

            result["notes"].append(
                "Legacy evidence: does not satisfy v3 "
                "correlation and provenance requirements"
            )

            if result["label"] == "No exposure observed":
                result["label"] = "Inconclusive"

                result["problems"].append(
                    "Legacy evidence insufficient for "
                    "negative exposure findings"
                )

            return result

        if schema != SCHEMA_VERSION:
            return inconclusive_report(
                run_dir, run, "Unsupported evidence schema"
            )

        if run.get("delivery_mode") == "synthetic":

            if read_tagged(run_dir / "fcm.jsonl"):
                return inconclusive_report(
                    run_dir, run,
                    "Unexpected live evidence in synthetic run"
                )

            injection_path = run_dir / "injection.json"

            receipt = (
                json.loads(
                    injection_path.read_text(
                        encoding="utf-8-sig"
                    )
                )
                if injection_path.is_file()
                else None
            )

            return evaluate_synthetic(
                run,
                receipt,
                read_tagged(
                    run_dir / "synthetic_events.jsonl"
                ),
                read_tagged(
                    run_dir / "notifications.jsonl"
                )
            )

        if run.get("delivery_mode") != "live":
            return inconclusive_report(
                run_dir, run,
                "Synthetic evaluation not implemented yet"
            )

        receipt_path = run_dir / "trigger.json"

        receipt = (
            json.loads(
                receipt_path.read_text(encoding="utf-8-sig")
            )
            if receipt_path.exists()
            else None
        )

        fcm = read_tagged(run_dir / "fcm.jsonl")
        notifications = read_tagged(
            run_dir / "notifications.jsonl"
        )

        inputs_file = (
            Path(inputs_path) if inputs_path is not None
            else find_inputs(run_dir)
        )
        inputs = None

        if inputs_file is not None and run["package"] != "com.sfgg.pushtest":
            try:
                inputs = load_inputs(inputs_file, run)
            except InputsError as exc:
                report = inconclusive_report(
                    run_dir, run, "Invalid experiment inputs"
                )
                report["notes"].append(str(exc))
                return report

        if run["package"] == "com.sfgg.pushtest":
            result = evaluate_controlled(
                run, receipt, fcm, notifications
            )
        elif run.get("experiment_type") == "exploratory":
            result = evaluate_generalized(
                run, fcm, notifications,
                {"sensitive_fields": {}, "expected_metadata": {}},
            )
            result.pop("_correlated_payload_events", None)
            result["correlation_method"] = "exploratory_payload_capture"
            result["exploratory"] = True
            result["problems"] = [
                problem for problem in result.get("problems", [])
                if problem != "No SDK payload correlated by a distinctive or corroborated value"
            ]
            if not result.get("correlated_payloads"):
                result["problems"].append(
                    "No primary Firebase payload was captured during exploratory observation"
                )
            result["problems"].append(
                "Exploratory capture has no experimental values; heuristic labels are unverified candidates"
            )
            result["limitations"].append(
                "Heuristic field labels identify candidates only; no experimental values were verified."
            )
        elif inputs is not None:
            result = evaluate_generalized(
                run, fcm, notifications, inputs
            )
            correlated = result.pop("_correlated_payload_events")

            expected = {}
            validation_path = run_dir / "metadata_validation.json"
            if run["package"] == "com.discord" and validation_path.is_file():
                expected.update(discord_expected_metadata(json.loads(
                    validation_path.read_text(encoding="utf-8-sig"))))
            expected.update(inputs["expected_metadata"])

            if expected:
                metadata = verify_expected_metadata(expected, correlated)
                metadata["verification_artifacts"] = {
                    name: ("experiment_inputs" if name in inputs["expected_metadata"]
                           else "metadata_validation.json")
                    for name in metadata["verified_metadata_fields"]
                }
                result["metadata_validation"] = metadata
            else:
                result["metadata_validation"] = {"status": "not_validated"}

            result["experiment_inputs"] = {
                "scenario": inputs["scenario"],
                "description": inputs["description"],
                "fields": {
                    name: {
                        "category": spec["category"],
                        "match_policy": spec["match_policy"],
                        "entry_status": spec["entry_status"],
                        "shareable": spec["shareable"],
                    }
                    for name, spec in inputs["sensitive_fields"].items()
                },
                "expected_metadata": {
                    name: {"semantic_category": spec["semantic_category"]}
                    for name, spec in expected.items()
                },
            }
        else:
            result = evaluate_third_party(
                run, fcm, notifications
            )

        if run["package"] == "com.discord" and inputs is None:
            validation_path = run_dir / "metadata_validation.json"

            result["metadata_validation"] = {
                "status": "not_validated"
            }

            if (
                validation_path.is_file()
                and result["label"] == "Confirmed exposure"
            ):
                try:
                    validation = json.loads(
                        validation_path.read_text(
                            encoding="utf-8-sig"
                        )
                    )

                    snapshots = correlated_snapshots(
                        run, fcm
                    )

                    metadata = verify_metadata(
                        run, snapshots, validation
                    )

                    # Same values through the general verifier: adds
                    # verification levels and observed field paths.
                    general = verify_expected_metadata(
                        discord_expected_metadata(validation),
                        [s.event for s in snapshots],
                    )
                    metadata["verification_levels"] = general["verification_levels"]
                    metadata["observed_paths"] = general["observed_paths"]
                    metadata["evidence_refs"] = general["evidence_refs"]
                    metadata["verification_artifacts"] = {
                        name: "metadata_validation.json"
                        for name in metadata["verified_metadata_fields"]
                    }

                    result["metadata_validation"] = metadata

                    if metadata["exact_matches"]:
                        result["limitations"] = [
                            note for note in result["limitations"]
                            if note != (
                                "Metadata exposure has not been "
                                "independently validated."
                            )
                        ]

                        result["limitations"].append(
                            "Verified metadata uses researcher-supplied "
                            "expected values; other fields remain unverified."
                        )

                except (
                    OSError, ValueError, KeyError,
                    TypeError, AttributeError
                ):
                    result["metadata_validation"] = {
                        "status": "invalid_evidence"
                    }

        result["instrumentation_coverage"] = summarize_sources(
            run, fcm
        )

        result["notification_coverage"] = summarize_notifications(
            run, notifications
        )

        result["app_state_verified"] = run.get(
            "app_state_verified", False
        )

        environment = run.get("environment") or {}

        result["base_apk_sha256"] = environment.get(
            "base_apk_sha256"
        )

        result["apk_set_sha256"] = environment.get(
            "apk_set_sha256"
        )

        # Preserve the original CLI's output interface.
        payload_hits = []
        alert_hits = []

        for name, field in result["field_findings"].items():
            for hit in field["payload_hits"]:
                payload_hits.append(
                    f"{name}: {hit['field']} ({hit['form']})"
                )

            for hit in field["notification_hits"]:
                alert_hits.append(
                    f"{name}: {hit['field']} ({hit['form']})"
                )

        result.update({
            "schema_version": schema,
            "app_version": (
                run.get("environment") or {}
            ).get("app_version"),
            "app_state": run.get("app_state", "unknown"),
            "marker": run.get("marker"),
            "marker_in_payload": sorted(set(payload_hits)),
            "marker_in_alert": sorted(set(alert_hits)),
            "fcm_payloads": sum(
                isinstance(e, dict)
                and e.get("event") == "fcm_payload"
                for e in fcm
            ),
            "alerts": sum(
                isinstance(e, dict)
                and e.get("event") == "notification_posted"
                for e in notifications
            ),
            "notes": result["limitations"]
        })

        return result

    except (
        OSError, ValueError, KeyError,
        TypeError, AttributeError
    ) as e:
        return inconclusive_report(
            run_dir,
            run if isinstance(run, dict) else {},
            f"Evidence could not be evaluated: {e}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", nargs="+", type=Path, help="one or more runs/<run_id> folders")
    parser.add_argument("--out", type=Path, default=Path("results"), help="output folder (default: results/)")
    args = parser.parse_args()

    for run_dir in args.runs:
        if not run_dir.is_dir():
            print(f"skip {run_dir}: not a folder", file=sys.stderr)
            continue
        result = match_run(run_dir)
        out_dir = args.out / (result["package"] or "unknown") / "matches"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{result['run_id']}.json").write_text(json.dumps(result, indent=2))
        where = ", ".join([f"payload:{h}" for h in result["marker_in_payload"]] +
                          [f"alert:{h}" for h in result["marker_in_alert"]]) or "-"
        print(f"{result['run_id']}  {result['package']}  {result['delivery_mode']}/{result['app_state']}  "
              f"{result['label']}  (found in: {where})")
        for p in result["problems"]:
            print(f"    problem: {p}")
        for n in result["notes"]:
            print(f"    note: {n}")


if __name__ == "__main__":
    main()
