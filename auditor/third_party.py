"""Conservative marker-based evaluation of third-party live runs."""

import re

from .contract import SCHEMA_VERSION, valid_marker
from .correlation import (
    same_run,
    timestamp,
    normalize_fcm_id,
    scope_notifications,
    RECEIVE_ACTIONS,
)
from .findings import marker_hits, ALERT_FIELDS
from .provenance import refs_for, count_summary


def evaluate_third_party(run, fcm, notifications):
    problems = []
    matches = []
    payload_hits = []
    alert_hits = []
    message_ids = set()

    marker = run.get("marker", "")
    fields = run.get("planted_values", {})
    body = fields.get("message_body", {})

    if (
        run.get("schema_version") != SCHEMA_VERSION
        or run.get("delivery_mode") != "live"
        or not isinstance(run.get("package"), str)
        or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+",
            run["package"]
        )
        or run["package"] == "com.sfgg.pushtest"
    ):
        raise ValueError("Unsupported third-party experiment")

    if (
        set(fields) != {"message_body"}
        or body.get("category") != "content"
        or body.get("value") != marker
        or not valid_marker(marker, "content")
    ):
        raise ValueError("Invalid third-party body marker")

    if not run.get("run_id"):
        raise ValueError("Missing run identity")

    start = timestamp(run.get("observation_started_at"))
    finished = timestamp(run.get("finished_at"))

    if finished < start:
        raise ValueError("Invalid observation chronology")

    def scoped(rows):
        result = []

        for event in rows:
            if not isinstance(event, dict):
                problems.append("Malformed evidence record")
            elif event.get("event") == "unreadable_line":
                problems.append("Unreadable evidence record")
            elif not same_run(run, event):
                problems.append("Foreign evidence record")
            else:
                result.append(event)

        return result

    fcm = scoped(fcm)
    notifications = scoped(notifications)

    fcm_kinds = {e.get("event") for e in fcm}
    alert_kinds = {
        e.get("event") for e in notifications
    }

    if run.get("status") != "fcm_observed":
        problems.append("Normal FCM observation not established")

    if run.get("errors"):
        problems.append("Collection errors recorded")

    if run.get("coverage_gap") is not False:
        problems.append("Coverage gap or unknown coverage")

    if run.get("both_collectors_ready") is not True:
        problems.append("Collector readiness not established")

    if "hook_ready" not in fcm_kinds:
        problems.append("SDK hook readiness missing")

    if "listener_ready" not in alert_kinds:
        problems.append("Notification listener readiness missing")

    bad_events = {
        "attach_error",
        "coverage_gap",
        "script_error",
        "hook_error",
        "parse_error",
        "listener_disconnected"
    }

    if bad_events & (fcm_kinds | alert_kinds):
        problems.append("Instrumentation failure recorded")

    ends = [
        timestamp(e.get("timestamp"))
        for e in fcm
        if e.get("event") == "observation_finished"
    ]

    if ends:
        end = min(ends)

        if not start <= end <= finished:
            raise ValueError("Invalid observation boundary")
    else:
        end = finished
        problems.append("Observation completion missing")

    for event in fcm:
        # Secondary candidates must never establish
        # genuine FCM content exposure on their own.
        if event.get("event") != "fcm_payload":
            continue

        if (
            event.get("delivery_mode") != "live"
            or event.get("instrumentation_source")
                != "firebase_sdk_handle_intent"
        ):
            problems.append("Unverified payload provenance")
            continue

        try:
            observed = timestamp(event.get("timestamp"))
        except ValueError:
            problems.append("Invalid payload timestamp")
            continue

        if not start <= observed <= end:
            continue

        payload = event.get("payload")

        if not isinstance(payload, dict):
            problems.append("Malformed SDK payload")
            continue

        if payload.get("action") not in RECEIVE_ACTIONS:
            continue

        extras = payload.get("extras")

        if not isinstance(extras, dict):
            problems.append("Malformed SDK extras")
            continue

        # The Frida agent caps captured fields; a truncated capture may
        # miss fields, so the measurement is incomplete (not invalid).
        if payload.get("truncated") is True:
            problems.append("Payload capture truncated")

        # For the initial third-party evaluator, require
        # the exact planted value in an SDK payload.
        hits = [
            hit for hit in marker_hits(extras, marker)
            if hit["form"] == "plain"
        ]

        if not hits:
            continue

        matches.append(event)
        payload_hits.extend(hits)

        message_id = normalize_fcm_id(
            extras.get("google.message_id")
        )

        if message_id:
            message_ids.add(message_id)

    # Notification matches are supporting observations,
    # not independently correlated FCM deliveries. Only notifications
    # inside the device-clock observation window count.
    inside, outside, window_report, window_problems, window_limits = (
        scope_notifications(run, notifications, start, end)
    )
    problems.extend(window_problems)

    def alert_values(event):
        return {name: event.get(name) for name in ALERT_FIELDS}

    for event in inside:
        alert_hits.extend(marker_hits(alert_values(event), marker))

    # A unique marker cannot legitimately appear before the experiment
    # started or after it ended; that indicates a chronology problem.
    if any(marker_hits(alert_values(e), marker) for e in outside):
        problems.append("Marker notification outside observation window")

    def payload_plain(event):
        return [
            h for h in marker_hits(event["payload"]["extras"], marker, True)
            if h["form"] == "plain"
        ]

    def alert_marker(event):
        return marker_hits(alert_values(event), marker, True)

    window_checked = window_report["method"] != "not_checked"

    # Secondary Bundle candidates inside the window that contain the marker
    # are kept as supporting references; they never establish exposure.
    candidates = []
    for event in fcm:
        if event.get("event") != "fcm_bundle_candidate":
            continue
        try:
            observed = timestamp(event.get("timestamp"))
        except ValueError:
            continue
        payload = event.get("payload")
        if (
            start <= observed <= end
            and isinstance(payload, dict)
            and isinstance(payload.get("extras"), dict)
        ):
            candidates.append(event)

    evidence_refs = (
        refs_for(matches, payload_plain, role="primary_sdk_payload",
                 within_window=True, input_name="message_body")
        + refs_for(candidates, payload_plain, role="secondary_candidate",
                   within_window=True, input_name="message_body")
        + refs_for(inside, alert_marker, role="supporting_notification",
                   within_window=True if window_checked else None,
                   input_name="message_body")
    )
    excluded_refs = refs_for(
        outside, alert_marker, role="supporting_notification",
        within_window=False, input_name="message_body")

    confirmed = bool(matches)

    if not confirmed:
        problems.append(
            "No SDK payload correlated by exact body marker"
        )

    if confirmed:
        quality = (
            "partial" if problems
            else "complete_within_scope"
        )
    else:
        quality = "inconclusive"

    def unique_hits(hits):
        return [
            {"field": field, "form": form}
            for field, form in sorted({
                (h["field"], h["form"]) for h in hits
            })
        ]

    return {
        "run_id": run["run_id"],
        "package": run["package"],
        "delivery_mode": "live",
        "measurement_quality": quality,
        "label": (
            "Confirmed exposure" if confirmed
            else "Inconclusive"
        ),
        "correlation_method": "exact_unique_body_marker",
        "sender_acceptance_verified": False,
        "correlated_payloads": len(matches),
        "correlated_message_ids": len(message_ids),
        "confirmed_fields": (
            ["message_body"] if confirmed else []
        ),
        "field_findings": {
            "message_body": {
                "category": "content",
                "expected_representation": None,
                "finding": (
                    "confirmed_exposure" if confirmed
                    else "undetermined"
                ),
                "payload_hits": unique_hits(payload_hits),
                "notification_hits": unique_hits(alert_hits),
                "evidence_refs": evidence_refs,
                "excluded_evidence_refs": excluded_refs,
                "evidence_counts": count_summary(evidence_refs)
            }
        },
        "problems": sorted(set(problems)),
        "limitations": [
            "Third-party sender acceptance is not independently verified.",
            "Correlation is based on the exact planted test message.",
            "Findings apply only to the monitored SDK boundary.",
            "Marker absence cannot establish third-party confidentiality.",
            "Notification matches do not establish FCM origin.",
            "Metadata exposure has not been independently validated."
        ] + window_limits,
        "notification_window": window_report
    }
