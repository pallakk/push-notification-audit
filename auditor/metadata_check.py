"""Verify known metadata against a marker-correlated Discord payload."""

import argparse
import json
from getpass import getpass
from pathlib import Path

from .correlation import (
    same_run,
    timestamp,
    normalize_fcm_id,
)
from .instrumentation import is_primary_firebase_observation
from .findings import marker_hits
from .third_party import evaluate_third_party
from .events import read_events


FIELDS = {
    "user_username": "Sending account username",
    "user_id": "Sending account user ID",
    "receiving_user_id": "Receiving account user ID",
    "channel_id": "Private conversation channel ID",
    "message_id": "Original test message ID"
}


class CorrelatedSnapshot(dict):
    """Payload data plus separately retained Firebase SDK message identity."""

    def __init__(self, extras, message_id, event):
        super().__init__(extras)
        self.sdk_message_id = message_id
        self.event = event


def correlated_snapshots(run, events):
    start = timestamp(run["observation_started_at"])

    end = min(
        timestamp(e["timestamp"])
        for e in events
        if same_run(run, e)
        and e.get("event") == "observation_finished"
    )

    snapshots = []

    for event in events:
        if not same_run(run, event):
            continue

        if event.get("event") != "fcm_payload":
            continue

        if event.get("delivery_mode") != "live":
            continue

        payload = event.get("payload", {})
        if not is_primary_firebase_observation(
            event.get("instrumentation_source"), payload
        ):
            continue

        if not start <= timestamp(event["timestamp"]) <= end:
            continue

        extras = payload.get("extras", {})

        if not isinstance(extras, dict):
            continue

        hits = marker_hits(extras, run["marker"])

        if not any(h["form"] == "plain" for h in hits):
            continue

        snapshots.append(CorrelatedSnapshot(extras, payload.get("message_id"), event))

    ids = {
        normalize_fcm_id(s.get("google.message_id") or s.sdk_message_id)
        for s in snapshots
    }

    if len(ids) != 1 or None in ids:
        raise ValueError(
            "Exactly one correlated message identity required"
        )

    return snapshots


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()

    path = args.run_dir

    run = json.loads(
        (path / "run.json").read_text(encoding="utf-8")
    )

    fcm = read_events(path / "fcm.jsonl")
    notes = read_events(path / "notifications.jsonl")

    report = evaluate_third_party(run, fcm, notes)

    if report["label"] != "Confirmed exposure":
        raise ValueError("No confirmed content correlation")

    snapshots = correlated_snapshots(run, fcm)

    print("Enter independently known Discord values.")
    print("Inputs are visible locally. Press Enter to skip a field.")
    print("Do not obtain expected values from captured payloads.")

    results = {}
    private_expected = {}

    for field, description in FIELDS.items():
        expected = input(description + ": ").strip()

        if not expected:
            results[field] = "not_tested"
            continue

        private_expected[field] = expected

        values = {
            str(s[field])
            for s in snapshots
            if field in s and s[field] is not None
        }

        if not values:
            result = "not_observed"
        elif values == {expected}:
            result = "exact_match"
        elif expected in values:
            result = "conflicting_observations"
        else:
            result = "mismatch"

        results[field] = result

    evidence = {
        "run_id": run["run_id"],
        "package": run["package"],
        "verification_method":
            "researcher_supplied_expected_values",
        "expected_values_private": private_expected,
        "field_results": results
    }

    destination = path / "metadata_validation.json"

    with destination.open("x", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2)

    print()
    print("=== Metadata verification results ===")

    for field, result in results.items():
        print(f"{field}: {result}")

    print()
    print("Exact matches:", sum(
        v == "exact_match" for v in results.values()
    ))

    print("Private validation evidence saved locally.")


if __name__ == "__main__":
    main()
