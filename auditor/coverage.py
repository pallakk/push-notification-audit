"""Cross-source grouping without promoting candidate evidence."""

from .correlation import normalize_fcm_id, same_run
from .instrumentation import is_primary_firebase_observation


SOURCES = {
    "fcm_payload": "firebase_sdk_handle_intent",
    "fcm_bundle_candidate": "basebundle_keyset"
}


def summarize_sources(run, events):
    groups = {}
    ungrouped = 0
    ignored = 0

    for event in events:
        if not isinstance(event, dict):
            continue

        kind = event.get("event")

        if kind not in SOURCES:
            continue

        source = event.get("instrumentation_source")

        expected = SOURCES[kind]
        if (not same_run(run, event) or event.get("delivery_mode") != "live"
                or (kind == "fcm_payload" and source not in {
                    "firebase_sdk_handle_intent", "firebase_sdk_on_message_received"
                })
                or (kind == "fcm_payload" and source == "firebase_sdk_on_message_received"
                    and not is_primary_firebase_observation(source, event.get("payload")))
                or (kind != "fcm_payload" and source != expected)):
            ignored += 1
            continue

        payload = event.get("payload")

        if not isinstance(payload, dict):
            ungrouped += 1
            continue

        extras = payload.get("extras")

        if not isinstance(extras, dict):
            ungrouped += 1
            continue

        message_id = normalize_fcm_id(
            extras.get("google.message_id") or payload.get("message_id")
        )

        if message_id is None:
            ungrouped += 1
            continue

        group = groups.setdefault(message_id, {
            "primary": [],
            "secondary": []
        })

        role = (
            "primary" if kind == "fcm_payload"
            else "secondary"
        )

        group[role].append({
            "extras": extras,
            "truncated": payload.get("truncated", False)
        })

    reports = []

    for message_id, group in sorted(groups.items()):
        primary = group["primary"]
        secondary = group["secondary"]

        primary_keys = {
            key
            for snapshot in primary
            for key in snapshot["extras"]
        }

        secondary_keys = {
            key
            for snapshot in secondary
            for key in snapshot["extras"]
        }

        exact_match = any(
            not a["truncated"]
            and not b["truncated"]
            and a["extras"] == b["extras"]
            for a in primary
            for b in secondary
        )

        reports.append({
            "message_id": message_id,
            "primary_observations": len(primary),
            "secondary_observations": len(secondary),
            "primary_observed": bool(primary),
            "observed_by_both": bool(primary and secondary),
            "candidate_only": bool(secondary and not primary),
            "exact_snapshot_match": exact_match,
            "primary_keys": sorted(primary_keys),
            "secondary_keys": sorted(secondary_keys),
            "secondary_only_keys": sorted(
                secondary_keys - primary_keys
            ) if primary else [],
            "primary_only_keys": sorted(
                primary_keys - secondary_keys
            ) if secondary else [],
            "truncation_observed": any(
                s["truncated"]
                for s in primary + secondary
            )
        })

    return {
        "primary_message_ids": sum(
            r["primary_observed"] for r in reports
        ),
        "candidate_only_message_ids": sum(
            r["candidate_only"] for r in reports
        ),
        "cross_source_message_ids": sum(
            r["observed_by_both"] for r in reports
        ),
        "exact_cross_source_matches": sum(
            r["exact_snapshot_match"] for r in reports
        ),
        "ungrouped_observations": ungrouped,
        "ignored_observations": ignored,
        "messages": reports,
        "limitations": [
            "Groups cover recorded events, not all device deliveries.",
            "Candidate-only observations do not establish FCM origin.",
            "Snapshots can differ as application processing progresses."
        ]
    }
