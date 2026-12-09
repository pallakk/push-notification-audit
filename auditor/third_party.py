"""Conservative marker-based evaluation of third-party live runs."""

from .contract import valid_marker
from .correlation import normalize_fcm_id
from .findings import marker_hits, ALERT_FIELDS
from .live_scope import check_third_party_identity, observe_live
from .provenance import refs_for, count_summary


def alert_values(event):
    return {name: event.get(name) for name in ALERT_FIELDS}


def evaluate_third_party(run, fcm, notifications):
    marker = run.get("marker", "")
    fields = run.get("planted_values", {})
    body = fields.get("message_body", {})

    check_third_party_identity(run)

    if (
        set(fields) != {"message_body"}
        or body.get("category") != "content"
        or body.get("value") != marker
        or not valid_marker(marker, "content")
    ):
        raise ValueError("Invalid third-party body marker")

    obs = observe_live(run, fcm, notifications)
    problems = list(obs.problems)

    def payload_plain(event):
        return [
            h for h in marker_hits(event["payload"]["extras"], marker, True)
            if h["form"] == "plain"
        ]

    def alert_marker(event):
        return marker_hits(alert_values(event), marker, True)

    # For the initial third-party evaluator, require
    # the exact planted value in an SDK payload.
    matches = [e for e in obs.eligible_payloads if payload_plain(e)]
    payload_hits = [h for e in matches for h in payload_plain(e)]
    message_ids = {
        normalize_fcm_id(e["payload"]["extras"].get("google.message_id")
                         or e["payload"].get("message_id"))
        for e in matches
    } - {None}

    # Notification matches are supporting observations, not independently
    # correlated FCM deliveries. Only in-window notifications count.
    alert_hits = [h for e in obs.notifications_inside for h in alert_marker(e)]

    # A unique marker cannot legitimately appear before the experiment
    # started or after it ended; that indicates a chronology problem.
    if any(alert_marker(e) for e in obs.notifications_outside):
        problems.append("Marker notification outside observation window")

    evidence_refs = (
        refs_for(matches, payload_plain, role="primary_sdk_payload",
                 within_window=True, input_name="message_body")
        # Secondary Bundle candidates are supporting references only.
        + refs_for(obs.candidates, payload_plain, role="secondary_candidate",
                   within_window=True, input_name="message_body")
        + refs_for(obs.notifications_inside, alert_marker,
                   role="supporting_notification",
                   within_window=True if obs.window_checked else None,
                   input_name="message_body")
    )
    excluded_refs = refs_for(
        obs.notifications_outside, alert_marker,
        role="supporting_notification", within_window=False,
        input_name="message_body")

    confirmed = bool(matches)

    if not confirmed:
        problems.append("No SDK payload correlated by exact body marker")

    if confirmed:
        quality = "partial" if problems else "complete_within_scope"
    else:
        quality = "inconclusive"

    def unique_hits(hits):
        return [
            {"field": field, "form": form}
            for field, form in sorted({(h["field"], h["form"]) for h in hits})
        ]

    return {
        "run_id": run["run_id"],
        "package": run["package"],
        "delivery_mode": "live",
        "measurement_quality": quality,
        "label": "Confirmed exposure" if confirmed else "Inconclusive",
        "correlation_method": "exact_unique_body_marker",
        "sender_acceptance_verified": False,
        "correlated_payloads": len(matches),
        "correlated_message_ids": len(message_ids),
        "confirmed_fields": ["message_body"] if confirmed else [],
        "field_findings": {
            "message_body": {
                "category": "content",
                "expected_representation": None,
                "finding": "confirmed_exposure" if confirmed else "undetermined",
                "payload_hits": unique_hits(payload_hits),
                "notification_hits": unique_hits(alert_hits),
                "evidence_refs": evidence_refs,
                "excluded_evidence_refs": excluded_refs,
                "evidence_counts": count_summary(evidence_refs),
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
        ] + obs.window_limitations,
        "notification_window": obs.window_report,
    }
