"""Field-level privacy findings for controlled live experiments."""

import base64

from .provenance import refs_for, count_summary
from .correlation import (
    correlate_controlled,
    scope_notifications,
    same_run,
    timestamp,
)

ALERT_FIELDS = (
    "title", "text", "bigText", "subText", "textLines"
)


def marker_hits(values, marker, with_path=False):
    """Find literal and recognizable encoded marker values."""
    hits = []

    forms = {
        "plain": marker,
        "lowercase": marker.lower(),
        "base64": base64.b64encode(
            marker.encode()
        ).decode()
    }

    # "field" keeps the historical dotted form for existing outputs;
    # "field_path" is unambiguous (keys such as google.message_id
    # contain literal dots).
    def visit(value, path, parts):
        if isinstance(value, dict):
            for key, item in value.items():
                visit(item, f"{path}.{key}" if path else key,
                      parts + [key])

        elif isinstance(value, list):
            for i, item in enumerate(value):
                visit(item, f"{path}[{i}]", parts + [i])

        elif isinstance(value, str):
            for form, candidate in forms.items():
                if candidate and candidate in value:
                    hit = {"field": path, "form": form}
                    if with_path:
                        hit["field_path"] = parts
                    hits.append(hit)
                    break

    visit(values, "", [])
    return hits


def expected_representation(mode, name):
    if mode == "sync":
        return "omitted"

    if mode == "encrypted" and name == "message_body":
        return "encrypted"

    return "plaintext"


def evaluate_controlled(run, receipt, fcm, notifications):
    """Separate measurement quality from observed privacy findings."""

    problems = []
    matches = []

    fields = run.get("planted_values", {})

    # Reject malformed or foreign evidence for negative conclusions.
    for rows in (fcm, notifications):
        for event in rows:
            if not isinstance(event, dict):
                problems.append("Malformed evidence record")
            elif event.get("event") == "unreadable_line":
                problems.append("Unreadable evidence record")
            elif not same_run(run, event):
                problems.append("Evidence belongs to another run")

    fcm = [
        e for e in fcm
        if isinstance(e, dict) and same_run(run, e)
    ]

    notifications = [
        e for e in notifications
        if isinstance(e, dict) and same_run(run, e)
    ]

    fcm_events = {e.get("event") for e in fcm}
    notification_events = {
        e.get("event") for e in notifications
    }

    if run.get("status") != "fcm_observed":
        problems.append("Run did not finish with normal FCM observation")

    if run.get("errors"):
        problems.append("Collector errors recorded")

    if run.get("coverage_gap") is not False:
        problems.append("Complete coverage not established")

    if run.get("both_collectors_ready") is not True:
        problems.append("Collector readiness not established")

    if "hook_ready" not in fcm_events:
        problems.append("Frida hook readiness missing")

    if "listener_ready" not in notification_events:
        problems.append("Notification listener readiness missing")

    bad_events = {
        "coverage_gap",
        "attach_error",
        "script_error",
        "hook_error",
        "parse_error",
        "listener_disconnected"
    }

    if bad_events & (fcm_events | notification_events):
        problems.append("Instrumentation failure or gap recorded")

    # Used only if the observation window cannot be established below:
    # notifications are kept but reported as not time-checked.
    window_notifications = [
        e for e in notifications
        if e.get("event") == "notification_posted"
    ]
    window_report = {"method": "not_checked", "tolerance_seconds": None}
    window_limits = [
        "Notification timing could not be checked because the "
        "observation window was not established."
    ]
    outside = []

    try:
        start = timestamp(run.get("observation_started_at"))
        finished = timestamp(run.get("finished_at"))

        if finished < start:
            raise ValueError("Invalid observation chronology")

        end = finished

        finish_events = [
            timestamp(e.get("timestamp"))
            for e in fcm
            if e.get("event") == "observation_finished"
        ]

        if not finish_events:
            problems.append("Observation completion event missing")
        else:
            end = min(finish_events)

            if not start <= end <= finished:
                raise ValueError("Invalid observation end")

        (window_notifications, outside, window_report,
         window_problems, window_limits) = scope_notifications(
            run, notifications, start, end
        )
        problems.extend(window_problems)

        if any(
            marker_hits({f: e.get(f) for f in ALERT_FIELDS}, spec["value"])
            for e in outside
            for spec in fields.values()
            if isinstance(spec, dict) and spec.get("value")
        ):
            problems.append("Marker notification outside observation window")

        if not isinstance(receipt, dict):
            raise ValueError("Acceptance receipt missing")

        mode = receipt.get("sender_mode")

        if mode not in {"leaky", "encrypted", "sync"}:
            raise ValueError("Invalid controlled sender mode")

        for name in fields:
            placement = receipt["placements"][name]

            if placement.get("representation") != (
                expected_representation(mode, name)
            ):
                raise ValueError("Unexpected marker representation")

        if timestamp(receipt.get("confirmed_at")) > end:
            problems.append("Acceptance returned after observation ended")

        eligible = []

        for event in fcm:
            if event.get("event") != "fcm_payload":
                continue

            if event.get("delivery_mode", "live") != "live":
                continue

            try:
                observed = timestamp(event.get("timestamp"))
            except ValueError:
                problems.append("Invalid payload timestamp")
                continue

            if start <= observed <= end:
                eligible.append(event)

                payload = event.get("payload")
                if isinstance(payload, dict) and payload.get("truncated") is True:
                    problems.append("Payload capture truncated")

        matches, correlation_problems = correlate_controlled(
            run, receipt, eligible
        )

        problems.extend(correlation_problems)


    except (ValueError, KeyError, TypeError, AttributeError) as e:
        problems.append(str(e))

    complete = bool(matches) and not problems

    if complete:
        quality = "complete_within_scope"
    elif matches:
        quality = "partial"
    else:
        quality = "inconclusive"

    findings = {}

    for name, spec in fields.items():
        marker = spec["value"]

        payload_hits = []
        alert_hits = []

        for event in matches:
            payload_hits.extend(marker_hits(
                event["payload"]["extras"], marker
            ))

        for event in window_notifications:
            values = {
                field: event.get(field)
                for field in ALERT_FIELDS
            }

            alert_hits.extend(marker_hits(values, marker))

        window_checked = window_report.get("method") != "not_checked"

        evidence_refs = (
            refs_for(
                matches,
                lambda e: marker_hits(e["payload"]["extras"], marker, True),
                role="primary_sdk_payload", within_window=True,
                input_name=name)
            + refs_for(
                window_notifications,
                lambda e: marker_hits(
                    {f: e.get(f) for f in ALERT_FIELDS}, marker, True),
                role="supporting_notification",
                within_window=True if window_checked else None,
                input_name=name)
        )
        excluded_refs = refs_for(
            outside,
            lambda e: marker_hits(
                {f: e.get(f) for f in ALERT_FIELDS}, marker, True),
            role="supporting_notification", within_window=False,
            input_name=name)

        representation = None

        if matches and isinstance(receipt, dict):
            representation = (
                receipt["placements"][name]["representation"]
            )

        if payload_hits:
            finding = "confirmed_exposure"

        elif complete and representation == "omitted":
            finding = "omitted_by_design"

        elif complete:
            finding = "not_observed"

        else:
            finding = "undetermined"

        findings[name] = {
            "category": spec["category"],
            "expected_representation": representation,
            "finding": finding,
            "payload_hits": payload_hits,
            "notification_hits": alert_hits,
            "evidence_refs": evidence_refs,
            "excluded_evidence_refs": excluded_refs,
            "evidence_counts": count_summary(evidence_refs)
        }

    confirmed = [
        name for name, spec in findings.items()
        if spec["finding"] == "confirmed_exposure"
    ]

    if confirmed:
        label = "Confirmed exposure"
    elif complete:
        label = "No exposure observed"
    else:
        label = "Inconclusive"

    return {
        "run_id": run.get("run_id"),
        "package": run.get("package"),
        "delivery_mode": "live",
        "measurement_quality": quality,
        "label": label,
        "correlated_payloads": len(matches),
        "confirmed_fields": confirmed,
        "field_findings": findings,
        "problems": sorted(set(problems)),
        "limitations": [
            "Findings apply only to the monitored SDK boundary.",
            "Marker absence is not proof of encryption.",
            "Notification marker matches do not independently prove FCM origin."
        ] + window_limits,
        "notification_window": window_report
    }
