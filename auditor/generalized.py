"""Generalized evaluation of live third-party runs with typed inputs.

Supports any number of researcher-defined sensitive fields (see
experiment_inputs.py). Uses the same collection and window checks as the
exact-marker evaluator (live_scope.py).

A field is confirmed only when a primary, in-window Firebase SDK payload
contains:
  - a strong (distinctive) match, or
  - a weak match that is independently corroborated, either
      * at the researcher's expected field path ("researcher_field_mapping"), or
      * in a payload that also contains a strong match for another input
        ("co_located_with_distinctive_value").
Uncorroborated weak matches are reported as candidate matches only.
Absence of a value never produces "No exposure observed" for a third-party
app.
"""

from .contract import valid_marker
from .findings import ALERT_FIELDS
from .live_scope import check_third_party_identity, observe_live
from .provenance import count_summary, evidence_ref
from .typed_match import match_value

PAYLOAD_BASE = ["payload", "extras"]


def _inputs_with_planted_marker(run, inputs):
    """Keep existing generated-marker experiments analyzable."""
    fields = dict(inputs["sensitive_fields"])
    body = (run.get("planted_values") or {}).get("message_body") or {}
    marker = body.get("value")
    if "message_body" not in fields and valid_marker(marker, "content"):
        fields["message_body"] = {
            "value": marker,
            "category": "communication_content",
            "match_policy": "exact_unique_marker",
            "entry_status": "planned",
            "expected_field_path": None,
            "shareable": True,
            "source": "run_planted_value",
        }
    return fields


def _ref(event, hit, role, within, name, extra=None):
    ref = evidence_ref(
        event, {"field_path": hit["field_path"], "form": hit["match_type"]},
        role=role, within_window=within, input_name=name,
    )
    ref["match_strength"] = hit["strength"]
    if hit.get("note"):
        ref["capture_limitations"] = ref["capture_limitations"] + [hit["note"]]
    if extra:
        ref.update(extra)
    return ref


def evaluate_generalized(run, fcm, notifications, inputs):
    check_third_party_identity(run)
    obs = observe_live(run, fcm, notifications)
    problems = list(obs.problems)
    fields = _inputs_with_planted_marker(run, inputs)

    def alerts(event):
        return {name: event.get(name) for name in ALERT_FIELDS}

    # Pass 1: raw hits per payload and field.
    payload_hits = {}  # id(event) -> {field: [hits]}
    for event in obs.eligible_payloads:
        extras = event["payload"]["extras"]
        payload_hits[id(event)] = {
            name: match_value(spec, extras) for name, spec in fields.items()
        }

    # Payloads correlated by at least one distinctive value.
    strong_fields = {
        id(event): {
            name for name, hits in payload_hits[id(event)].items()
            if any(h["strength"] == "strong" for h in hits)
        }
        for event in obs.eligible_payloads
    }
    correlated_payloads = [
        e for e in obs.eligible_payloads if strong_fields[id(e)]
    ]

    findings = {}
    any_weak_uncorroborated = False

    for name, spec in fields.items():
        refs, excluded = [], []
        confirmed_basis = set()
        candidate = False
        expected = spec.get("expected_field_path")

        for event in obs.eligible_payloads:
            for hit in payload_hits[id(event)][name]:
                if hit["strength"] == "strong":
                    basis = "distinctive_value"
                elif expected is not None and hit["field_path"] == expected:
                    basis = "researcher_field_mapping"
                elif strong_fields[id(event)] - {name}:
                    basis = "co_located_with_distinctive_value"
                else:
                    basis = None

                if basis:
                    confirmed_basis.add(basis)
                else:
                    candidate = True

                refs.append(_ref(
                    event, hit, "primary_sdk_payload", True, name,
                    {"correlation_basis": basis},
                ))

        for event in obs.candidates:
            for hit in match_value(spec, event["payload"]["extras"]):
                refs.append(_ref(event, hit, "secondary_candidate", True, name))

        within = True if obs.window_checked else None
        notification_hits = []
        for event in obs.notifications_inside:
            for hit in match_value(spec, alerts(event)):
                notification_hits.append(hit)
                refs.append(_ref(event, hit, "supporting_notification", within, name))

        for event in obs.notifications_outside:
            for hit in match_value(spec, alerts(event)):
                excluded.append(_ref(event, hit, "supporting_notification", False, name))
                if hit["strength"] == "strong":
                    problems.append("Marker notification outside observation window")

        if confirmed_basis:
            status = "confirmed_exposure"
        elif candidate:
            status = "candidate_match"
            any_weak_uncorroborated = True
        else:
            status = "undetermined"

        primary = [r for r in refs if r["evidence_role"] == "primary_sdk_payload"]
        findings[name] = {
            "category": spec["category"],
            "match_policy": spec["match_policy"],
            "entry_status": spec["entry_status"],
            "input_source": spec.get("source", "experiment_inputs"),
            "finding": status,
            "correlation_basis": sorted(confirmed_basis),
            "payload_hits": sorted(
                [{"field": ".".join(map(str, r["field_path"][2:])),
                  "form": r["match_type"]} for r in primary],
                key=lambda h: (h["field"], h["form"])),
            "notification_hits": sorted(
                [{"field": ".".join(map(str, h["field_path"])),
                  "form": h["match_type"]} for h in notification_hits],
                key=lambda h: (h["field"], h["form"])),
            "evidence_refs": refs,
            "excluded_evidence_refs": excluded,
            "evidence_counts": count_summary(refs),
        }

    confirmed = sorted(n for n, f in findings.items() if f["finding"] == "confirmed_exposure")
    candidates = sorted(n for n, f in findings.items() if f["finding"] == "candidate_match")

    if not confirmed:
        problems.append(
            "No SDK payload correlated by a distinctive or corroborated value")
    if any_weak_uncorroborated:
        problems.append("Weak match without independent corroboration")

    if confirmed:
        # An uncorroborated weak match alongside a confirmed field is
        # a reporting note, not a measurement problem.
        blocking = [p for p in problems
                    if p != "Weak match without independent corroboration"]
        quality = "partial" if blocking else "complete_within_scope"
    else:
        quality = "inconclusive"

    return {
        "run_id": run["run_id"],
        "package": run["package"],
        "delivery_mode": "live",
        "measurement_quality": quality,
        "label": "Confirmed exposure" if confirmed else "Inconclusive",
        "correlation_method": "typed_experimental_inputs",
        "sender_acceptance_verified": False,
        "correlated_payloads": len(correlated_payloads),
        "confirmed_fields": confirmed,
        "candidate_fields": candidates,
        "field_findings": findings,
        "problems": sorted(set(problems)),
        "limitations": [
            "Experimental values were supplied by the researcher; entry is "
            "confirmed only where entry_status says so.",
            "Low-entropy values (dates, numbers, short text) require "
            "corroboration and are otherwise reported as candidate matches.",
            "Findings apply only to the monitored SDK boundary.",
            "Value absence cannot establish third-party confidentiality.",
            "Notification matches do not establish FCM origin.",
            "Encoded values (Base64, URL encoding) are reversible and are not encryption.",
        ] + obs.window_limitations,
        "notification_window": obs.window_report,
        "_correlated_payload_events": correlated_payloads,
    }
