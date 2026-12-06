"""Correlate controlled sender receipts with observed FCM messages."""

import re
from datetime import datetime

from .contract import SCHEMA_VERSION


RECEIVE_ACTIONS = {
    "com.google.android.c2dm.intent.RECEIVE",
    "com.google.firebase.messaging.RECEIVE_DIRECT_BOOT"
}


def normalize_fcm_id(value):
    """Normalize Firebase API resource names to message IDs."""
    if not isinstance(value, str) or not value.strip():
        return None

    value = value.strip()

    match = re.fullmatch(
        r"projects/[^/]+/messages/([^/]+)", value
    )

    if match:
        return match.group(1)

    if "/" in value:
        return None

    return value


def timestamp(value):
    """Parse a timezone-aware evidence timestamp."""
    if not isinstance(value, str):
        raise ValueError("Missing timestamp")

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        raise ValueError("Timestamp lacks timezone")

    return result


def same_run(run, event):
    return (
        event.get("run_id") == run.get("run_id")
        and event.get("package") == run.get("package")
    )


def validate_receipt(run, receipt):
    """Verify that the acceptance receipt belongs to this experiment."""
    if not isinstance(receipt, dict):
        raise ValueError("Missing acceptance receipt")

    if run.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported run schema")

    if receipt.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported receipt schema")

    if run.get("package") != "com.sfgg.pushtest":
        raise ValueError("Not a controlled experiment")

    if not same_run(run, receipt):
        raise ValueError("Receipt belongs to another experiment")

    if (
        run.get("delivery_mode") != "live"
        or receipt.get("delivery_mode") != "live"
    ):
        raise ValueError("Live delivery required")

    if receipt.get("method") != "controlled_fcm_send":
        raise ValueError("Unexpected trigger method")

    if receipt.get("status") != "accepted":
        raise ValueError("Firebase acceptance not established")

    if not normalize_fcm_id(receipt.get("message_id")):
        raise ValueError("Invalid Firebase message ID")

    planned = run.get("planted_values", {})
    placed = receipt.get("placements", {})

    if set(planned) != set(placed):
        raise ValueError("Receipt fields do not match experiment")

    for name, spec in planned.items():
        if (
            placed[name].get("value") != spec.get("value")
            or placed[name].get("category") != spec.get("category")
        ):
            raise ValueError("Receipt marker mismatch")

    start = timestamp(run.get("observation_started_at"))
    prepared = timestamp(receipt.get("prepared_at"))
    accepted = timestamp(receipt.get("confirmed_at"))

    if not start <= prepared <= accepted:
        raise ValueError("Invalid trigger chronology")


def correlate_controlled(run, receipt, events):
    """Return matching inbound events and correlation problems."""
    try:
        validate_receipt(run, receipt)
        expected_id = normalize_fcm_id(receipt["message_id"])
        prepared = timestamp(receipt["prepared_at"])

    except (ValueError, TypeError, KeyError, AttributeError) as e:
        return [], [str(e)]

    matches = []

    for event in events:
        if not isinstance(event, dict):
            continue

        if not same_run(run, event):
            continue

        if event.get("event") != "fcm_payload":
            continue

        if event.get("delivery_mode") != "live":
            continue

        if event.get("instrumentation_source") != "firebase_sdk_handle_intent":
            continue

        payload = event.get("payload")

        if not isinstance(payload, dict):
            continue

        if payload.get("action") not in RECEIVE_ACTIONS:
            continue

        extras = payload.get("extras")

        if not isinstance(extras, dict):
            continue

        observed_id = normalize_fcm_id(
            extras.get("google.message_id")
        )

        if observed_id != expected_id:
            continue

        try:
            observed = timestamp(event.get("timestamp"))
        except ValueError:
            continue

        if observed < prepared:
            continue

        # Device arrival can precede the sender receiving
        # the Firebase acceptance response.
        matches.append(event)

    if not matches:
        return [], [
            "No inbound FCM event matched the accepted message ID"
        ]

    return matches, []
