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


# Notification timestamps come from the Android device clock, while run
# boundaries and SDK payload timestamps come from the host clock. They must
# never be compared directly.
#
# device_clock_offset_seconds (device minus host) is measured once with
# `date +%s`, which has one-second resolution, plus adb round-trip latency.
NOTIFICATION_CLOCK_TOLERANCE_SECONDS = 2.0


def _epoch(value):
    return timestamp(value).timestamp()


def notification_window(run, host_start, host_end):
    """Device-clock bounds for notifications observed during a run.

    Returns (window, problem). window is None when no check is possible.
    Prefers an explicit device-clock window, then the recorded clock offset.
    Never invents a value when neither was recorded.
    """
    device_window = run.get("device_notification_window")

    if device_window is not None:
        try:
            start = device_window["start_epoch_inclusive"]
            end = device_window["end_epoch_exclusive"]
            valid = (
                isinstance(device_window, dict)
                and device_window.get("clock_source") == "android_device_utc"
                and device_window.get("resolution_seconds") == 1
                and type(start) is int
                and type(end) is int
                and 0 < start < end
            )
        except (KeyError, TypeError):
            valid = False

        if not valid:
            return None, "Invalid device notification window"

        # One-second resolution: allow one tick on each side.
        return {
            "method": "device_notification_window",
            "start_epoch": start - 1,
            "end_epoch": end + 1,
            "tolerance_seconds": 1,
        }, None

    offset = run.get("device_clock_offset_seconds")

    if offset is None:
        return None, None

    if (
        isinstance(offset, bool)
        or not isinstance(offset, (int, float))
        or offset != offset          # NaN
        or abs(offset) > 86400
    ):
        return None, "Invalid device clock offset"

    tolerance = NOTIFICATION_CLOCK_TOLERANCE_SECONDS

    return {
        "method": "host_window_plus_device_clock_offset",
        "start_epoch": host_start.timestamp() + offset - tolerance,
        "end_epoch": host_end.timestamp() + offset + tolerance,
        "tolerance_seconds": tolerance,
    }, None


def scope_notifications(run, notifications, host_start, host_end):
    """Split posted notifications by whether they fall in the observation window.

    Returns (inside, outside, report, problems, limitations).
    Lifecycle events (listener_ready, heartbeats) are not filtered here.
    When the window cannot be established, posted notifications are
    preserved as unchecked references and excluded from the in-window count.
    """
    posted = [
        e for e in notifications
        if isinstance(e, dict) and e.get("event") == "notification_posted"
    ]

    window, problem = notification_window(run, host_start, host_end)
    problems = [problem] if problem else []
    limitations = []

    report = {
        "method": window["method"] if window else "not_checked",
        "tolerance_seconds": window["tolerance_seconds"] if window else None,
        "posted": len(posted),
        "inside_window": 0,
        "unchecked": 0,
        "outside_window": 0,
        "invalid_timestamp": 0,
    }

    if window is None:
        limitations.append(
            "Notification timing was not checked against the observation "
            "window: no valid device clock window or offset was recorded."
        )
        report["unchecked"] = len(posted)
        return posted, [], report, problems, limitations

    inside, outside = [], []

    for event in posted:
        try:
            observed = _epoch(event.get("timestamp"))
        except ValueError:
            report["invalid_timestamp"] += 1
            problems.append("Invalid notification timestamp")
            continue

        if window["start_epoch"] <= observed <= window["end_epoch"]:
            inside.append(event)
        else:
            outside.append(event)

    report["inside_window"] = len(inside)
    report["outside_window"] = len(outside)

    return inside, outside, report, problems, limitations
