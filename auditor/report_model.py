"""One analysis model for every report.

build_run_model() gathers the matcher result, evidence, diagnostics,
checks, controls, static analysis and classification into a private
model. shareable_model() then builds the shareable view field by field
from an allowlist; it never copies the private model and deletes parts.

The readable report and the developer report both render from this model,
so they cannot disagree about verdicts or findings.
"""

import json
from pathlib import Path

from matcher import match_run, read_tagged

from .contract import valid_marker
from .controls import evaluate_control
from .diagnostics import diagnose, measurement_checks
from .evidence import load_run
from .experiment_inputs import find_inputs, load_inputs, InputsError
from .field_classifier import classify_fields, load_annotations
from .findings import ALERT_FIELDS
from .provenance import EVIDENCE_KEY, public_ref, strip_tags
from .static_view import compare_static_dynamic, static_detail
from .app_identity import run_app_identity
from .instrumentation import is_primary_firebase_observation
from .metadata_check import FIELDS as DISCORD_METADATA_LABELS

MODEL_SCHEMA_VERSION = 1
LOG_LIMIT_BYTES = 200_000

VERDICT_TEXT = {
    "Confirmed exposure": "Sensitive experimental information was directly observed at the monitored incoming Firebase SDK boundary.",
    "Potential exposure": "A locally constructed (synthetic) notification showed that the app can display this information. Real server delivery was not tested.",
    "No exposure observed": "In this controlled experiment, the planted information was not observed at the monitored boundary. This applies only to the tested scenario.",
    "Inconclusive": "The evidence does not establish a finding. This is not evidence that the app protects privacy.",
}

QUALITY_TEXT = {
    "complete_within_scope": "The required measurement checks passed within the monitored experiment scope.",
    "partial": "Some measurement checks failed or were incomplete. Positive findings stand, but other information may have been missed.",
    "inconclusive": "The measurement was not complete enough to support a conclusion.",
    "legacy_unverified": "Historical evidence recorded before the current evidence rules; treated as unverified.",
}

CATEGORY_LABELS = {
    "communication_content": "Private message content",
    "personal_identity": "Personal identity",
    "relationship_metadata": "Relationship and conversation metadata",
    "message_metadata": "Message metadata",
    "health": "Health information",
    "location": "Location information",
    "financial": "Financial information",
    "activity": "Activity information",
    "account_device_identifier": "Account and device identifiers",
    "other": "Other researcher-defined information",
    "unknown": "Unclassified information",
}

# v3 contract categories and controlled fields mapped to semantic categories.
V3_CATEGORIES = {"content": "communication_content", "metadata": "personal_identity"}

STATUS_LABELS = {
    "confirmed_exposure": "Confirmed exposure",
    "potential_exposure": "Potential exposure",
    "candidate_match": "Candidate match (not confirmed)",
    "not_observed": "Not observed within scope",
    "omitted_by_design": "Omitted by design",
    "undetermined": "Not established",
    "independently_verified": "Independently verified",
}

CHECK_STATUS_TEXT = {
    "passed": "Passed", "failed": "Failed",
    "not_recorded": "Not recorded", "not_applicable": "Not applicable",
}

MATCH_TEXT = {
    "exact_marker": "appeared in readable form",
    "exact_text": "appeared in readable form",
    "normalized_text": "appeared in readable form after case and spacing normalization",
    "encoded_base64": "appeared Base64-encoded (readable after decoding; encoding is not encryption)",
    "encoded_url": "appeared URL-encoded (readable after decoding)",
    "normalized_lowercase": "appeared in lower case",
    "typed_date": "appeared as the same calendar date",
    "typed_numeric": "appeared as the same number",
    "structured_subset": "appeared as the same structured values",
}


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _located(row):
    """Event dict with its location as plain fields (for private views)."""
    if not isinstance(row, dict):
        return {"unparsed_value": row}
    location = row.get(EVIDENCE_KEY) or {}
    return {
        "source_file": location.get("source_file"),
        "line_number": location.get("line_number"),
        "record": strip_tags(row),
    }


# ---- experiment inputs ------------------------------------------------------

def _input_rows(run, result, inputs, receipt, injection):
    """Planned, confirmed-entered and observed status of every input."""
    findings = result.get("field_findings") or {}
    rows = []

    planted = run.get("planted_values") or {}
    trigger_ok = isinstance(receipt, dict) and receipt.get("status") == "accepted"
    injected = isinstance(injection, dict)

    for name, spec in planted.items():
        if inputs and name in inputs["sensitive_fields"]:
            continue
        if not isinstance(spec, dict):
            continue
        value = spec.get("value")
        if trigger_ok:
            entered = "sent by controlled sender"
        elif injected:
            entered = "injected locally (synthetic)"
        else:
            entered = "not independently confirmed"
        rows.append({
            "name": name,
            "category": V3_CATEGORIES.get(spec.get("category"), "unknown"),
            "match_policy": "exact_unique_marker",
            "planned": True,
            "entry": entered,
            "observed": findings.get(name, {}).get("finding"),
            "_value": value,
            "_shareable": valid_marker(value, "content") or valid_marker(value, "metadata"),
        })

    for name, spec in (inputs or {}).get("sensitive_fields", {}).items():
        rows.append({
            "name": name,
            "category": spec["category"],
            "match_policy": spec["match_policy"],
            "planned": True,
            "entry": ("confirmed entered by researcher"
                      if spec["entry_status"] == "confirmed_entered"
                      else "not independently confirmed"),
            "observed": findings.get(name, {}).get("finding"),
            "_value": spec["value"],
            "_shareable": spec["shareable"] or (
                isinstance(spec["value"], str)
                and (valid_marker(spec["value"], "content")
                     or valid_marker(spec["value"], "metadata"))),
        })
    return rows


# ---- narrative pieces --------------------------------------------------------

def _description(run, inputs, control):
    if inputs and inputs.get("description"):
        return inputs["description"], "researcher_provided"
    if isinstance(run.get("scenario_description"), str):
        return run["scenario_description"], "researcher_provided"
    if control:
        return control["purpose"], "control_definition"
    # Factual summary from configuration only. Never invent a scenario.
    parts = [
        f"{'Synthetic' if run.get('delivery_mode') == 'synthetic' else 'Live'} experiment on {run.get('package')}"
    ]
    if run.get("scenario"):
        parts.append(f"scenario \"{run['scenario']}\"")
    state = run.get("app_state_requested") or run.get("app_state")
    if state and state != "unknown":
        parts.append(f"app requested in the {state}")
    if run.get("observe_seconds"):
        parts.append(f"observed for {run['observe_seconds']} seconds")
    return ", ".join(parts) + ".", "configuration"


def _flow(run, result, fcm, notifications):
    refs = [r for f in (result.get("field_findings") or {}).values()
            for r in f.get("evidence_refs", [])]
    synthetic = result.get("delivery_mode") == "synthetic"
    hook_ready = any(isinstance(e, dict) and e.get("event") == "hook_ready" for e in fcm)
    listener = any(isinstance(e, dict) and e.get("event") == "listener_ready" for e in notifications)
    payload_match = any(r["evidence_role"] == "primary_sdk_payload" for r in refs)
    note_refs = [r for r in refs
                 if r["evidence_role"] in ("supporting_notification", "synthetic_notification")]
    note_match = any(r.get("within_observation_window") is True for r in note_refs)

    if synthetic:
        boundary = ("observed", "A locally constructed payload was injected on the device (no real delivery).")
    elif payload_match:
        boundary = ("observed", "Experimental information was captured here.")
    elif hook_ready:
        boundary = ("monitored_not_observed", "Monitored, but the experimental information was not captured here.")
    else:
        boundary = ("not_monitored", "This boundary was not successfully monitored.")

    if note_match:
        notification = ("observed", "A posted notification contained experimental information.")
    elif any(r.get("within_observation_window") is None for r in note_refs):
        notification = ("context", "A matching callback was retained, but its timing could not be verified.")
    elif listener:
        notification = ("monitored_not_observed", "Monitored, but no matching notification was recorded.")
    else:
        notification = ("not_monitored", "Notifications were not successfully monitored.")

    return [
        {"stage": "app_backend", "label": "App or app backend", "status": "context",
         "note": "Not instrumented. Shown for architectural context only."},
        {"stage": "provider", "label": "Third-party notification provider (Firebase Cloud Messaging)",
         "status": "context" if not synthetic else "not_involved",
         "note": ("Not instrumented. Provider-side handling is inferred, not measured."
                  if not synthetic else "Not involved: the payload was constructed on the device.")},
        {"stage": "sdk_boundary", "label": "Incoming Firebase SDK boundary on the device",
         "status": boundary[0], "note": boundary[1]},
        {"stage": "app_processing", "label": "App processing", "status": "context",
         "note": "Not instrumented."},
        {"stage": "android_notification", "label": "Android notification", "status": notification[0],
         "note": notification[1]},
    ]


def _explain(finding, synthetic):
    refs = finding.get("evidence_refs", [])
    status = finding.get("finding")
    primary = [r for r in refs if r["evidence_role"] == "primary_sdk_payload"
               and r.get("correlation_basis", "distinctive_value")]
    if status == "confirmed_exposure" and primary:
        how = sorted({MATCH_TEXT.get(r["match_type"], "appeared") for r in primary})
        text = "The experimental value " + " and ".join(how) + " in the incoming Firebase payload."
        basis = finding.get("correlation_basis") or []
        if "researcher_field_mapping" in basis:
            text += " It was tied to the experiment by the researcher's stated field."
        if "co_located_with_distinctive_value" in basis:
            text += " It was tied to the experiment by a distinctive value in the same payload."
        return text
    if status == "potential_exposure" or (synthetic and status == "confirmed_exposure"):
        return "The value was shown in the notification produced from a locally constructed payload."
    if status == "candidate_match":
        return ("A matching low-entropy value appeared, but nothing independent ties it to the "
                "experiment, so it is not counted as exposure.")
    if status == "not_observed":
        return "The value was not observed at the monitored boundary in this controlled run."
    if status == "omitted_by_design":
        return "The experiment deliberately left this value out of the payload."
    return "No finding was established for this value."


def _findings(result, synthetic):
    groups = {}
    for name, finding in (result.get("field_findings") or {}).items():
        category = finding.get("category")
        category = V3_CATEGORIES.get(category, category) or "unknown"
        primary_fields = sorted({h["field"] for h in finding.get("payload_hits", [])})
        note_fields = sorted({h["field"] for h in finding.get("notification_hits", [])})
        groups.setdefault(category, []).append({
            "name": name,
            "status": finding.get("finding"),
            "status_label": STATUS_LABELS.get(finding.get("finding"), finding.get("finding")),
            "explanation": _explain(finding, synthetic),
            "technical_payload_fields": primary_fields,
            "technical_notification_fields": note_fields,
            "synthetic_input_field": finding.get("synthetic_input_field"),
            "correlation_basis": finding.get("correlation_basis") or [],
            "evidence_counts": finding.get("evidence_counts"),
            "evidence_refs": finding.get("evidence_refs", []),
            "excluded_evidence_refs": finding.get("excluded_evidence_refs", []),
        })

    metadata = result.get("metadata_validation") or {}
    categories = (result.get("experiment_inputs") or {}).get("expected_metadata") or {}
    discord_categories = {
        "user_username": "personal_identity", "user_id": "personal_identity",
        "receiving_user_id": "personal_identity",
        "channel_id": "relationship_metadata", "message_id": "message_metadata",
    }
    for name in metadata.get("verified_metadata_fields") or []:
        category = (categories.get(name) or {}).get("semantic_category") \
            or discord_categories.get(name, "unknown")
        paths = (metadata.get("observed_paths") or {}).get(name) or []
        artifact = (metadata.get("verification_artifacts") or {}).get(name)
        semantic = (metadata.get("verified_field_semantics") or {}).get(name)
        description = ("Sender display name" if semantic == "sender_display_name"
                       else DISCORD_METADATA_LABELS.get(name) if artifact == "metadata_validation.json"
                       else None)
        groups.setdefault(category, []).append({
            "name": name,
            "description": description,
            "status": "independently_verified",
            "status_label": STATUS_LABELS["independently_verified"],
            "explanation": "The correlated payload contained a value equal to the researcher's controlled expected value.",
            "technical_payload_fields": sorted({".".join(map(str, p)) for p in paths}),
            "technical_notification_fields": [],
            "correlation_basis": ["controlled_expected_value"],
            "evidence_counts": None,
            "evidence_refs": (metadata.get("evidence_refs") or {}).get(name, []),
            "verification_artifact": artifact,
            "excluded_evidence_refs": [],
        })

    order = list(CATEGORY_LABELS)
    return [
        {"category": c, "category_label": CATEGORY_LABELS.get(c, c), "fields": groups[c]}
        for c in sorted(groups, key=lambda c: order.index(c) if c in order else len(order))
    ]


def _why(result, findings):
    label = result.get("label")
    if label not in ("Confirmed exposure", "Potential exposure"):
        return ["No privacy implication can be drawn from this run alone."]
    out = []
    for group in findings:
        statuses = {f["status"] for f in group["fields"]}
        if label == "Confirmed exposure" and statuses & {"confirmed_exposure", "independently_verified"}:
            if group["category"] == "communication_content":
                out.append(
                    "The message content was present at the monitored incoming Firebase SDK boundary. "
                    "This indicates that notification delivery can involve sensitive content that users "
                    "may expect to remain within private communication.")
            else:
                out.append(
                    f"{group['category_label']} was present at the monitored incoming Firebase SDK "
                    "boundary. Users may expect this information to stay within the app they trusted with it.")
        elif label == "Potential exposure" and "potential_exposure" in statuses:
            out.append(
                f"{group['category_label']}: the app displayed this information for a constructed "
                "payload. This shows possible propagation, not real delivery.")
    out.append("The monitored boundary is on the device. What the provider stores or how it is used was not measured.")
    return out


def _recommendations(result, findings):
    if result.get("label") not in ("Confirmed exposure", "Potential exposure"):
        return []
    cats = {g["category"] for g in findings
            for f in g["fields"]
            if f["status"] in ("confirmed_exposure", "independently_verified", "potential_exposure")}
    encoded = any(r["match_type"] in ("encoded_base64", "encoded_url")
                  for g in findings for f in g["fields"] for r in f["evidence_refs"])
    recs = []
    metadata_categories = {"personal_identity", "relationship_metadata",
                           "account_device_identifier", "message_metadata"}
    if cats - metadata_categories:
        recs.append(("Avoid placing sensitive content in plaintext push payloads.",
                     "May require fetching content after the push, which adds latency and needs connectivity."))
        recs.append(("Encrypt sensitive notification content before submitting it to the provider, where appropriate.",
                     "Needs key management on the device; the provider still sees metadata and timing."))
        recs.append(("Consider sending an opaque event identifier and retrieving the content over an authenticated channel.",
                     "Adds a network request when the notification arrives."))
    if cats & metadata_categories:
        recs.append(("Minimize notification metadata such as account, sender and conversation identifiers.",
                     "Some identifiers may be needed for routing or grouping notifications."))
    recs.append(("Consider privacy-preserving notification previews (for example, hiding content on the lock screen).",
                 "Affects only what is displayed, not what is delivered through the provider."))
    if encoded:
        recs.insert(0, ("Do not rely on Base64 or URL encoding for confidentiality.",
                        "Encoding is reversible by anyone; it is not encryption."))
    return [{"recommendation": r, "trade_off": t} for r, t in recs]


def _safe_segments(text, safe_values):
    """Show safe experimental values; replace every other part with a marker."""
    if not isinstance(text, str):
        return None
    pieces = []
    rest = text
    while rest:
        positions = [(rest.find(v), v) for v in safe_values if v and v in rest]
        if not positions:
            pieces.append("[other text redacted]" if rest.strip() else rest)
            break
        index, value = min(positions)
        before = rest[:index]
        if before.strip():
            pieces.append("[other text redacted] ")
        pieces.append(value)
        rest = rest[index + len(value):]
        if rest and not rest.strip():
            break
    return "".join(pieces) if pieces else None


def _notifications(result, notifications, safe_values):
    lines = set()
    for f in (result.get("field_findings") or {}).values():
        for r in f.get("evidence_refs", []):
            if r["evidence_role"] in ("supporting_notification", "synthetic_notification") \
                    and r.get("within_observation_window") is True:
                lines.add((r["source_file"], r["line_number"]))
    out = []
    for event in notifications:
        if not isinstance(event, dict):
            continue
        loc = event.get(EVIDENCE_KEY) or {}
        if (loc.get("source_file"), loc.get("line_number")) not in lines:
            continue
        fields = {f: event.get(f) for f in ALERT_FIELDS if event.get(f)}
        out.append({
            "source_file": loc.get("source_file"),
            "line_number": loc.get("line_number"),
            "timestamp": event.get("timestamp"),
            "private_fields": fields,
            "shareable_fields": {
                f: (_safe_segments(v, safe_values) if isinstance(v, str)
                    else "[redacted]")
                for f, v in fields.items()
            },
        })
    return out


def _failure_summary(description, checks, diagnostics, evidence, result):
    if result.get("label") != "Inconclusive":
        return None
    passed = [c["label"] for c in checks if c["status"] == "passed"]
    failed = [c["label"] for c in checks if c["status"] == "failed"] + \
             [d["title"] for d in diagnostics]
    preserved = [f"{name} ({count} records)" for name, count in
                 evidence.summary()["record_counts"].items()] + \
                [n for n in evidence.present_files if not n.endswith(".jsonl")]
    possible = []
    if any(isinstance(e, dict) and e.get("event") == "fcm_payload"
           for e in evidence.rows("fcm.jsonl")):
        possible.append("Captured payloads can still be inspected in the private developer report.")
    possible.append("The diagnostic information below can guide a repeat run.")
    return {
        "attempted": description,
        "worked": passed,
        "failed": list(dict.fromkeys(failed)),
        "evidence_preserved": preserved,
        "conclusions_still_possible": possible,
        "why_no_further_conclusions": list(dict.fromkeys(
            d["effect_on_interpretation"] for d in diagnostics)) or [
            "The intended experimental value was not correlated with monitored evidence."],
        "how_to_repeat_or_repair": list(dict.fromkeys(d["next_steps"] for d in diagnostics)),
    }


def _timeline(run, fcm, notifications, synthetic_events):
    entries = []
    offset = run.get("device_clock_offset_seconds")
    for key, label in (("started_at", "Experiment started"),
                       ("observation_started_at", "Observation started"),
                       ("finished_at", "Experiment finished")):
        if run.get(key):
            entries.append({"timestamp": run[key], "clock": "host", "source": "run.json",
                            "line_number": None, "event": key, "label": label})
    for rows, source, clock in ((fcm, "fcm.jsonl", "host"),
                                (synthetic_events, "synthetic_events.jsonl", "host"),
                                (notifications, "notifications.jsonl", "device")):
        for row in rows:
            if not isinstance(row, dict):
                continue
            loc = row.get(EVIDENCE_KEY) or {}
            entries.append({
                "timestamp": row.get("timestamp"), "clock": clock, "source": source,
                "line_number": loc.get("line_number"), "event": row.get("event"),
                "label": row.get("event"),
            })
    for sample in run.get("app_state_samples") or []:
        if isinstance(sample, dict):
            entries.append({"timestamp": sample.get("timestamp"), "clock": "host",
                            "source": "run.json", "line_number": None,
                            "event": "app_state_sample",
                            "label": f"App state sampled: {sample.get('state')}"})
    entries.sort(key=lambda e: str(e["timestamp"]))
    return {"entries": entries, "device_clock_offset_seconds": offset,
            "note": "Host and device clocks differ; device times are shown as recorded."}


def _primary_secondary(fcm):
    """Pair primary and secondary snapshots by message ID (private)."""
    from .correlation import normalize_fcm_id
    groups = {}
    for row in fcm:
        if not isinstance(row, dict) or row.get("event") not in ("fcm_payload", "fcm_bundle_candidate"):
            continue
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        extras = payload.get("extras") if isinstance(payload.get("extras"), dict) else None
        if extras is None:
            continue
        mid = normalize_fcm_id(extras.get("google.message_id") or payload.get("message_id"))
        if not mid:
            continue
        role = "primary" if row["event"] == "fcm_payload" else "secondary"
        loc = row.get(EVIDENCE_KEY) or {}
        groups.setdefault(mid, {"primary": [], "secondary": []})[role].append({
            "line_number": loc.get("line_number"), "extras": extras,
            "truncated": bool(payload.get("truncated")),
        })
    out = []
    for mid, g in sorted(groups.items()):
        if not g["primary"] or not g["secondary"]:
            out.append({"correlation_basis": "google.message_id", "primary": g["primary"],
                        "secondary": g["secondary"], "shared_fields": [], "primary_only": [],
                        "secondary_only": [], "differing_values": [], "exact_agreement": False})
            continue
        p, s = g["primary"][0]["extras"], g["secondary"][0]["extras"]
        shared = sorted(set(p) & set(s))
        out.append({
            "correlation_basis": "google.message_id",
            "primary": g["primary"], "secondary": g["secondary"],
            "shared_fields": shared,
            "primary_only": sorted(set(p) - set(s)),
            "secondary_only": sorted(set(s) - set(p)),
            "differing_values": [k for k in shared if p[k] != s[k]],
            "exact_agreement": p == s and not g["primary"][0]["truncated"]
                               and not g["secondary"][0]["truncated"],
        })
    return out


# ---- main builder -----------------------------------------------------------

def build_run_model(run_dir, static_path=None, inputs_path=None, annotations_path=None):
    run_dir = Path(run_dir)
    evidence = load_run(run_dir)
    run = evidence.run or {}
    result = match_run(run_dir, inputs_path)

    fcm = read_tagged(run_dir / "fcm.jsonl")
    notifications = read_tagged(run_dir / "notifications.jsonl")
    synthetic_events = read_tagged(run_dir / "synthetic_events.jsonl")
    receipt = evidence.documents.get("trigger.json")
    injection = evidence.documents.get("injection.json")

    inputs = None
    inputs_file = Path(inputs_path) if inputs_path else find_inputs(run_dir)
    if inputs_file and run.get("package") != "com.sfgg.pushtest":
        try:
            inputs = load_inputs(inputs_file, run)
        except InputsError:
            inputs = None

    static = _read_json(static_path) if static_path else None
    annotations = load_annotations(annotations_path) if annotations_path else {}

    synthetic = result.get("delivery_mode") == "synthetic"
    control = evaluate_control(run, result, receipt)
    description, description_source = _description(run, inputs, control)
    inputs_rows = _input_rows(run, result, inputs, receipt, injection)
    safe_values = [r["_value"] for r in inputs_rows
                   if r["_shareable"] and isinstance(r["_value"], str)]

    diag = diagnose(run, result, fcm, notifications)
    checks = measurement_checks(run, result, fcm, notifications, static)
    findings = _findings(result, synthetic)
    env = run.get("environment") or {}
    states = run.get("app_state_samples") or []
    observation_counts = {
        "primary_fcm_payloads": sum(
            1 for event in fcm
            if isinstance(event, dict) and event.get("event") == "fcm_payload"
            and is_primary_firebase_observation(
                event.get("instrumentation_source"), event.get("payload")
            )
        ),
        "secondary_bundle_candidates": sum(
            1 for event in fcm if isinstance(event, dict)
            and event.get("event") == "fcm_bundle_candidate"
        ),
        "notification_callbacks": sum(
            1 for event in notifications if isinstance(event, dict)
            and event.get("event") == "notification_posted"
        ),
        "synthetic_payload_observations": int(isinstance(injection, dict)),
    }

    model = {
        "model_schema_version": MODEL_SCHEMA_VERSION,
        "run_id": result.get("run_id"),
        "evidence_origin": run.get("fixture_origin") or "original",
        "app": run_app_identity(run, static),
        "experiment": {
            "date": run.get("observation_started_at") or run.get("started_at"),
            "scenario": (inputs or {}).get("scenario") or run.get("scenario"),
            "experiment_type": run.get("experiment_type", "messaging"),
            "delivery_mode": result.get("delivery_mode"),
            "synthetic_variant": result.get("synthetic_variant"),
            "controlled_sender_mode": (receipt or {}).get("sender_mode") if isinstance(receipt, dict) else None,
            "requested_app_state": run.get("app_state_requested") or run.get("app_state"),
            "observed_app_state": sorted({s.get("state") for s in states if isinstance(s, dict)}) or None,
            "app_state_verified": run.get("app_state_verified"),
            "observe_seconds": run.get("observe_seconds"),
            "description": description,
            "description_source": description_source,
            "inputs": inputs_rows,
        },
        "verdict": result.get("label"),
        "verdict_text": VERDICT_TEXT.get(result.get("label"), ""),
        "measurement_quality": result.get("measurement_quality"),
        "measurement_quality_text": QUALITY_TEXT.get(result.get("measurement_quality"), ""),
        "correlation_method": result.get("correlation_method"),
        "control": control,
        "flow": _flow(run, result, fcm, notifications),
        "findings": findings,
        "metadata": {
            "status": (result.get("metadata_validation") or {}).get("status", "not_validated"),
            "verified_fields": (result.get("metadata_validation") or {}).get("verified_metadata_fields", []),
            "tested_fields": (result.get("metadata_validation") or {}).get("tested_fields"),
            "verified_field_semantics": (result.get("metadata_validation") or {}).get("verified_field_semantics", {}),
        },
        "notifications": _notifications(result, notifications, safe_values),
        "why_it_matters": _why(result, findings),
        "checks": [dict(c, status_text=CHECK_STATUS_TEXT[c["status"]]) for c in checks],
        "diagnostics": diag["diagnostics"],
        "failure_summary": _failure_summary(description, checks, diag["diagnostics"], evidence, result),
        "recommendations": _recommendations(result, findings),
        "limitations": list(dict.fromkeys(result.get("limitations") or result.get("notes") or [])),
        "notification_window": result.get("notification_window"),
        "observation_counts": observation_counts,
        "correlated_payloads": result.get("correlated_payloads"),
        "exact_cross_source_matches": (result.get("instrumentation_coverage") or {}).get("exact_cross_source_matches"),
        "static": static_detail(static) if static else None,
        "static_dynamic": compare_static_dynamic(static, run, result, fcm) if static else None,
        "technical": {
            "run_id": result.get("run_id"),
            "app_version": env.get("app_version"),
            "base_apk_sha256": env.get("base_apk_sha256"),
            "apk_set_sha256": env.get("apk_set_sha256"),
            "android_api": env.get("android_api"),
            "build_fingerprint": env.get("build_fingerprint"),
            "cpu_architecture": env.get("abi") or env.get("cpu_architecture"),
            "frida_version": env.get("frida_version"),
            "tool_version": run.get("auditor_version") or env.get("auditor_version"),
            "tool_commit": run.get("git_commit") or env.get("git_commit"),
            "scenario": run.get("scenario"),
            "app_state_method": run.get("app_state_method"),
            "app_state_sample_count": run.get("app_state_sample_count"),
            "capture_sources": sorted({
                e.get("instrumentation_source") for e in fcm
                if isinstance(e, dict) and e.get("instrumentation_source")}),
            "device_clock_offset_seconds": run.get("device_clock_offset_seconds"),
        },
        "evidence_check": evidence.summary(),
        "private": {
            "run_json": run,
            "trigger": receipt,
            "injection": injection,
            "metadata_validation": evidence.documents.get("metadata_validation.json"),
            "inputs": inputs,
            "matcher_result": strip_tags(result),
            "fcm_records": [_located(r) for r in fcm],
            "notification_records": [_located(r) for r in notifications],
            "synthetic_records": [_located(r) for r in synthetic_events],
            "field_classification": classify_fields(
                result, fcm, result.get("metadata_validation"), annotations),
            "primary_secondary": _primary_secondary(fcm),
            "timeline": _timeline(run, fcm, notifications, synthetic_events),
            "diagnostic_details": diag["private_details"],
            "run_errors": list(run.get("errors") or []),
            "instrumentation_errors": [
                _located(r) for r in fcm + notifications
                if isinstance(r, dict) and r.get("event") in (
                    "attach_error", "script_error", "hook_error", "parse_error",
                    "listener_disconnected", "coverage_gap", "unreadable_line")],
            "logs": _logs(run_dir),
            "evidence_issues": evidence.summary()["issues"],
        },
    }
    return model


def _logs(run_dir):
    logs = {}
    for name in ("maestro.log", "setup.log", "collector.log"):
        path = Path(run_dir) / name
        if path.is_file():
            data = path.read_bytes()[:LOG_LIMIT_BYTES]
            logs[name] = {
                "text": data.decode("utf-8", errors="replace"),
                "truncated": path.stat().st_size > LOG_LIMIT_BYTES,
            }
    return logs


# ---- shareable view ---------------------------------------------------------

def _share_refs(refs):
    return [public_ref(r) for r in refs]


def shareable_model(model):
    """Allowlisted, value-redacted copy. Built from scratch, never by deletion."""
    exp = model["experiment"]
    findings = []
    for group in model["findings"]:
        findings.append({
            "category": group["category"],
            "category_label": group["category_label"],
            "fields": [{
                "name": f["name"],
                "description": f.get("description"),
                "status": f["status"],
                "status_label": f["status_label"],
                "explanation": f["explanation"],
                "technical_payload_fields": f["technical_payload_fields"],
                "technical_notification_fields": f["technical_notification_fields"],
                "synthetic_input_field": f.get("synthetic_input_field"),
                "correlation_basis": f["correlation_basis"],
                "evidence_counts": f["evidence_counts"],
                "evidence_refs": _share_refs(f["evidence_refs"]),
                "verification_artifact": f.get("verification_artifact"),
            } for f in group["fields"]],
        })
    static = model.get("static")
    classifications = []
    private = model.get("private") or {}
    for item in private.get("field_classification", []):
        refs = []
        path = item.get("field_path", [])
        for located in private.get("fcm_records", []):
            record = located.get("record") or {}
            value = (record.get("payload") or {}).get("extras")
            current = value
            try:
                for part in path:
                    current = current[part]
            except (KeyError, IndexError, TypeError):
                continue
            refs.append({
                "source_file": located.get("source_file"),
                "line_number": located.get("line_number"),
                "boundary": record.get("instrumentation_boundary"),
                "event": record.get("event"),
            })
        classifications.append({
            "field_path": list(path),
            "suggested_meaning": item.get("suggested_meaning"),
            "semantic_category": item.get("semantic_category"),
            "evidence_status": item.get("evidence_status"),
            "observed_in": dict(item.get("observed_in") or {}),
            "evidence_refs": refs,
        })
    return {
        "model_schema_version": model["model_schema_version"],
        "report_kind": "shareable",
        "attempt": {
            key: model["attempt"].get(key)
            for key in ("status", "stage", "next_action")
        } if model.get("attempt") else None,
        "sharing_note": "Intended for sharing after researcher review. Redaction is conservative but not a guarantee of anonymity.",
        "run_id": model["run_id"],
        "evidence_origin": model["evidence_origin"],
        "app": dict(model["app"]),
        "experiment": {
            "date": exp["date"],
            "scenario": exp["scenario"],
            "experiment_type": exp.get("experiment_type", "messaging"),
            "delivery_mode": exp["delivery_mode"],
            "synthetic_variant": exp["synthetic_variant"],
            "controlled_sender_mode": exp["controlled_sender_mode"],
            "requested_app_state": exp["requested_app_state"],
            "observed_app_state": exp["observed_app_state"],
            "app_state_verified": exp["app_state_verified"],
            "observe_seconds": exp["observe_seconds"],
            "description": exp["description"],
            "description_source": exp["description_source"],
            "inputs": [{
                "name": r["name"],
                "category": r["category"],
                "category_label": CATEGORY_LABELS.get(r["category"], r["category"]),
                "match_policy": r["match_policy"],
                "planned": r["planned"],
                "entry": r["entry"],
                "observed": r["observed"],
                "value": r["_value"] if r["_shareable"] else None,
                "value_redacted": not r["_shareable"],
            } for r in exp["inputs"]],
        },
        "verdict": model["verdict"],
        "verdict_text": model["verdict_text"],
        "measurement_quality": model["measurement_quality"],
        "measurement_quality_text": model["measurement_quality_text"],
        "correlation_method": model["correlation_method"],
        "control": dict(model["control"]) if model["control"] else None,
        "flow": [dict(s) for s in model["flow"]],
        "findings": findings,
        "observation_counts": dict(model.get("observation_counts") or {}),
        "correlated_payloads": model["correlated_payloads"],
        "exact_cross_source_matches": model["exact_cross_source_matches"],
        "field_classification": classifications,
        "metadata": {
            "status": model["metadata"]["status"],
            "verified_fields": list(model["metadata"]["verified_fields"]),
            "tested_fields": model["metadata"]["tested_fields"],
            "verified_field_semantics": dict(model["metadata"]["verified_field_semantics"]),
        },
        "notifications": [{
            "source_file": n["source_file"],
            "line_number": n["line_number"],
            "timestamp": n["timestamp"],
            "fields": dict(n["shareable_fields"]),
        } for n in model["notifications"]],
        "why_it_matters": list(model["why_it_matters"]),
        "checks": [dict(c) for c in model["checks"]],
        "diagnostics": [dict(d) for d in model["diagnostics"]],
        "failure_summary": dict(model["failure_summary"]) if model["failure_summary"] else None,
        "recommendations": [dict(r) for r in model["recommendations"]],
        "limitations": list(model["limitations"]),
        "notification_window": dict(model["notification_window"]) if model["notification_window"] else None,
        "static": {"report": "static_report.html", "available": bool(static)} if static else None,
        "static_dynamic": model.get("static_dynamic"),
        "technical": {k: model["technical"][k] for k in (
            "run_id", "app_version", "base_apk_sha256", "apk_set_sha256", "android_api",
            "cpu_architecture", "frida_version", "tool_version", "tool_commit",
            "app_state_method", "app_state_sample_count", "capture_sources",
            "device_clock_offset_seconds")},
        "evidence_check": {
            "present_files": model["evidence_check"]["present_files"],
            "record_counts": model["evidence_check"]["record_counts"],
            "issue_count": len(model["evidence_check"]["issues"]),
            "issue_locations": [
                {"source_file": i["source_file"], "line_number": i["line_number"], "code": i["code"]}
                for i in model["evidence_check"]["issues"]],
        },
    }
