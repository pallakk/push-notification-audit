"""Evidence references: link every finding to the original record.

Evaluators receive event dictionaries. matcher.match_run tags each event
with a private "_evidence" key holding its source file and line number
(see tag_records). Evaluators then call evidence_ref() for every match so
that findings keep the exact record and field that caused them.

Field paths are lists, not dotted strings, because payload keys such as
"google.message_id" contain literal dots.
"""

import hashlib

from .correlation import normalize_fcm_id

EVIDENCE_KEY = "_evidence"

MATCH_TYPES = {
    "plain": "exact_marker",
    "lowercase": "normalized_lowercase",
    "base64": "encoded_base64",
}

# Base path of the matched values inside each event type.
BASE_PATHS = {
    "fcm_payload": ["payload", "extras"],
    "fcm_bundle_candidate": ["payload", "extras"],
    "notification_posted": [],
}


def tag_records(records):
    """Turn EvidenceRecords into event dicts tagged with their location.

    Output matches matcher.read_jsonl item for item (same length and order),
    plus the "_evidence" tag on every dict.
    """
    rows = []

    for record in records:
        location = {
            "source_file": record.source_file,
            "line_number": record.line_number,
        }

        if record.data is None:
            rows.append({"event": "unreadable_line", EVIDENCE_KEY: location})
        elif isinstance(record.data, dict):
            rows.append({**record.data, EVIDENCE_KEY: location})
        else:
            rows.append(record.data)

    return rows


def strip_tags(value):
    """Remove provenance tags before showing or exporting a record."""
    if isinstance(value, dict):
        return {k: strip_tags(v) for k, v in value.items() if k != EVIDENCE_KEY}
    if isinstance(value, list):
        return [strip_tags(v) for v in value]
    return value


def message_ref(event):
    """Private, non-reversible reference for the FCM message identifier."""
    payload = event.get("payload") if isinstance(event, dict) else None
    extras = payload.get("extras") if isinstance(payload, dict) else None
    if not isinstance(extras, dict):
        return None
    message_id = normalize_fcm_id(
        extras.get("google.message_id") or payload.get("message_id")
    )
    if not message_id:
        return None
    return "sha256:" + hashlib.sha256(message_id.encode()).hexdigest()[:16]


def evidence_ref(event, hit=None, *, role, within_window, input_name=None):
    """Build a structured reference for one matched (or excluded) record."""
    location = event.get(EVIDENCE_KEY) or {}
    kind = event.get("event")
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}

    limitations = []
    if payload.get("truncated") or event.get("truncated"):
        limitations.append("capture_truncated")
    if role == "supporting_notification":
        limitations.append("notification_does_not_establish_fcm_origin")
    if role == "secondary_candidate":
        limitations.append("candidate_does_not_establish_fcm_origin")

    ref = {
        "source_file": location.get("source_file"),
        "line_number": location.get("line_number"),
        "timestamp": event.get("timestamp"),
        "run_id": event.get("run_id"),
        "package": event.get("package"),
        "event_type": kind,
        "instrumentation_source": event.get("instrumentation_source"),
        "evidence_role": role,
        "input_name": input_name,
        "field_path": None,
        "match_type": None,
        "message_ref": message_ref(event),
        "within_observation_window": within_window,
        "process_id": event.get("pid"),
        "capture_limitations": limitations,
    }

    if hit is not None:
        ref["field_path"] = BASE_PATHS.get(kind, []) + list(hit.get("field_path") or [])
        ref["match_type"] = MATCH_TYPES.get(hit.get("form"), hit.get("form"))

    return ref


def refs_for(events, hits_fn, *, role, within_window, input_name=None):
    """Evidence refs for every hit in every event."""
    refs = []
    for event in events:
        for hit in hits_fn(event):
            refs.append(evidence_ref(
                event, hit, role=role, within_window=within_window,
                input_name=input_name,
            ))
    return refs


def count_summary(refs):
    """Keep different kinds of counts separate (handover section 7)."""
    primary = [r for r in refs if r["evidence_role"] == "primary_sdk_payload"]
    records = {(r["source_file"], r["line_number"]) for r in primary}
    messages = {r["message_ref"] for r in primary if r["message_ref"]}
    fields = {tuple(r["field_path"] or []) for r in primary}
    notifications = {
        (r["source_file"], r["line_number"])
        for r in refs if r["evidence_role"] in
        ("supporting_notification", "synthetic_notification")
    }
    return {
        "primary_payload_records": len(records),
        "distinct_message_ids": len(messages),
        "matching_payload_fields": len(fields),
        "notification_records": len(notifications),
    }


# Fields of an evidence reference that are safe in shareable outputs.
# message_ref and process_id are left out: they can link a report to
# provider routing identifiers or a specific device session.
PUBLIC_REF_FIELDS = (
    "source_file", "line_number", "timestamp", "event_type",
    "instrumentation_source", "evidence_role", "input_name", "field_path",
    "match_type", "within_observation_window", "capture_limitations",
)


def public_ref(ref):
    return {key: ref.get(key) for key in PUBLIC_REF_FIELDS}
