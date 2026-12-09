"""Evaluate local synthetic notification propagation."""

import re

from .contract import SCHEMA_VERSION
from .correlation import same_run, timestamp
from .findings import marker_hits, ALERT_FIELDS
from .provenance import refs_for, count_summary

PACKAGE = "com.sfgg.pushtest"

FIELD_MAP = {
    "message_body": "text",
    "sender": "sender"
}


def evaluate_synthetic(run, receipt, events, notifications):

    problems = []
    findings = {}
    fields = run.get("planted_values", {})

    try:

        if (
            run.get("schema_version") != SCHEMA_VERSION
            or run.get("delivery_mode") != "synthetic"
            or run.get("package") != PACKAGE
        ):
            raise ValueError("Unsupported synthetic experiment")

        if set(fields) != set(FIELD_MAP):
            raise ValueError("Unexpected synthetic fields")

        body = fields["message_body"]["value"]
        sender = fields["sender"]["value"]

        if (
            not body or not sender or body == sender
            or body != run.get("marker")
            or fields["message_body"]["category"] != "content"
            or fields["sender"]["category"] != "metadata"
        ):
            raise ValueError("Invalid synthetic marker plan")

        if (
            run.get("status") != "synthetic_observed"
            or run.get("errors")
            or run.get("listener_ready") is not True
            or run.get("synthetic_agent_loaded") is not True
        ):
            raise ValueError("Synthetic collection incomplete")

        guidance = run["static_guidance"]

        if (
            guidance["selected_fields"] != FIELD_MAP
            or guidance["base_apk_sha256"] !=
                run["environment"]["base_apk_sha256"]
            or not set(FIELD_MAP.values()) <=
                set(guidance["candidate_keys"])
        ):
            raise ValueError("Static guidance mismatch")

        variant = run.get("synthetic_variant", "plaintext")

        if variant not in {"plaintext", "minimal"}:
            raise ValueError("Unsupported synthetic variant")

        message_id = run.get("synthetic_message_id")

        if message_id is None:
            # Preserve compatibility with earlier experiments.
            message_id = "synthetic-" + body
        elif (
            not isinstance(message_id, str)
            or not re.fullmatch(
                r"synthetic-[a-f0-9]{32}", message_id
            )
            or body in message_id
            or sender in message_id
        ):
            raise ValueError("Invalid independent routing ID")

        expected_extras = {
            "sender": sender,
            "google.message_id": message_id
        }

        if variant == "plaintext":
            expected_extras["text"] = body

        if not isinstance(receipt, dict):
            raise ValueError("Injection receipt missing")

        if not same_run(run, receipt):
            raise ValueError("Injection receipt identity mismatch")

        if (
            receipt.get("event") != "synthetic_injected"
            or receipt.get("delivery_mode") != "synthetic"
            or receipt.get("planted_value") != body
            or receipt.get("entrypoint") !=
                "FirebaseMessagingService.handleIntent"
            or receipt.get("extras") != expected_extras
        ):
            raise ValueError("Injection receipt does not match plan")

        start = timestamp(run["observation_started_at"])
        end = timestamp(run["observation_finished_at"])
        finished = timestamp(run["finished_at"])

        injected_at = timestamp(
            receipt["injection_started_at"]
        )

        completed_at = timestamp(
            receipt["injection_completed_at"]
        )

        if not (
            start <= injected_at <= completed_at <= end <= finished
        ):
            raise ValueError("Invalid synthetic chronology")

        for record in events + notifications:

            if (
                not isinstance(record, dict)
                or not same_run(run, record)
            ):
                raise ValueError("Foreign or malformed evidence")

            if record.get("event") in {
                "synthetic_agent_error",
                "listener_disconnected",
                "coverage_gap",
                "fcm_payload"
            }:
                raise ValueError("Invalid synthetic lifecycle evidence")

        lifecycle = [
            "synthetic_listener_ready",
            "synthetic_injection_started",
            "synthetic_injection_completed",
            "synthetic_observation_finished"
        ]

        lifecycle_times = []

        for name in lifecycle:

            matching = [
                record for record in events
                if record.get("event") == name
            ]

            if len(matching) != 1:
                raise ValueError("Missing or duplicate lifecycle event")

            lifecycle_times.append(
                timestamp(matching[0]["timestamp"])
            )

        if lifecycle_times != sorted(lifecycle_times):
            raise ValueError("Invalid lifecycle ordering")

        if not (
            lifecycle_times[0] <= start
            <= lifecycle_times[1] <= injected_at
            <= completed_at <= lifecycle_times[2]
            <= end <= lifecycle_times[3] <= finished
        ):
            raise ValueError("Lifecycle timestamps disagree")

        # Never compare Android notification timestamps
        # directly against host injection timestamps.
        window = run.get("device_notification_window")

        if not isinstance(window, dict):
            raise ValueError("Device notification window missing")

        device_start = window["start_epoch_inclusive"]
        device_end = window["end_epoch_exclusive"]

        if (
            window.get("clock_source") != "android_device_utc"
            or window.get("resolution_seconds") != 1
            or type(device_start) is not int
            or type(device_end) is not int
            or not 0 < device_start < device_end
        ):
            raise ValueError("Invalid device notification window")

        if not any(
            record.get("event") == "listener_ready"
            and timestamp(record["timestamp"]).timestamp()
                < device_start + 1
            for record in notifications
        ):
            raise ValueError("Independent listener readiness missing")

        eligible = [
            record for record in notifications
            if record.get("event") == "notification_posted"
            and device_start
                <= timestamp(record["timestamp"]).timestamp()
                < device_end
        ]

        for name, spec in fields.items():

            hits = []

            for record in eligible:

                hits.extend(marker_hits(
                    {
                        field: record.get(field)
                        for field in ALERT_FIELDS
                    },
                    spec["value"]
                ))

            hits = [
                hit for hit in hits
                if hit["form"] == "plain"
            ]

            omitted = (
                variant == "minimal"
                and name == "message_body"
            )

            if omitted and hits:
                raise ValueError(
                    "Unexpected omitted marker in notification"
                )

            evidence_refs = refs_for(
                eligible,
                lambda r, v=spec["value"]: [
                    h for h in marker_hits(
                        {f: r.get(f) for f in ALERT_FIELDS}, v, True)
                    if h["form"] == "plain"
                ],
                role="synthetic_notification", within_window=True,
                input_name=name)

            findings[name] = {
                "evidence_refs": evidence_refs,
                "excluded_evidence_refs": [],
                "evidence_counts": count_summary(evidence_refs),
                "category": spec["category"],
                "synthetic_input_field": FIELD_MAP[name],
                "expected_representation": (
                    "omitted" if omitted else "plaintext"
                ),
                "finding": (
                    "omitted_by_design" if omitted
                    else "potential_exposure" if hits
                    else "not_observed"
                ),
                "payload_hits": [],
                "notification_hits": hits
            }

    except (
        ValueError, KeyError, TypeError, AttributeError
    ) as exc:
        problems.append(str(exc))
        findings = {}

    propagated = sorted(
        name for name, finding in findings.items()
        if finding["finding"] == "potential_exposure"
    )

    if not propagated:

        problems.append(
            "No validated synthetic marker propagation established"
        )

        for name in FIELD_MAP:

            findings[name] = {
                "category": (
                    "content" if name == "message_body"
                    else "metadata"
                ),
                "synthetic_input_field": FIELD_MAP[name],
                "expected_representation": "plaintext",
                "finding": "undetermined",
                "payload_hits": [],
                "notification_hits": []
            }

    alert_hits = sorted({
        f"{name}: {hit['field']} ({hit['form']})"
        for name, finding in findings.items()
        for hit in finding["notification_hits"]
    })

    limitations = [
        "Locally constructed payload; no genuine FCM delivery established.",
        "Synthetic propagation demonstrates hypothetical client behavior.",
        "Server-side sensitive data transmission cannot be inferred.",
        "Static guidance validates selected controlled-receiver fields.",
        "Missing propagation is not proof of privacy protection.",
        "Notification timing uses device UTC with one-second boundary resolution.",
        "Continuous listener coverage and lock-screen visibility are not established."
    ]

    if not run.get("synthetic_message_id"):
        limitations.append(
            "Legacy synthetic routing ID contains the body marker."
        )

    environment = run.get("environment") or {}

    return {
        "schema_version": run.get("schema_version"),
        "run_id": run.get("run_id"),
        "package": run.get("package"),
        "delivery_mode": "synthetic",
        "synthetic_variant": run.get(
            "synthetic_variant", "plaintext"
        ),
        "app_version": environment.get("app_version"),
        "base_apk_sha256": environment.get("base_apk_sha256"),
        "apk_set_sha256": environment.get("apk_set_sha256"),
        "app_state": run.get("app_state", "unknown"),
        "app_state_verified": False,
        "marker": run.get("marker"),
        "label": (
            "Potential exposure" if propagated
            else "Inconclusive"
        ),
        "measurement_quality": (
            "complete_within_scope" if propagated
            else "inconclusive"
        ),
        "correlation_method":
            "synthetic_receipt_and_unique_notification_markers",
        "confirmed_fields": [],
        "potential_exposure_fields": propagated,
        "field_findings": findings,
        "marker_in_payload": [],
        "marker_in_alert": alert_hits,
        "fcm_payloads": 0,
        "alerts": sum(
            isinstance(record, dict)
            and same_run(run, record)
            and record.get("event") == "notification_posted"
            for record in notifications
        ),
        "problems": sorted(set(problems)),
        "limitations": limitations,
        "notes": limitations
    }
