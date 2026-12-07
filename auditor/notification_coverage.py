"""Group notification callbacks by Android notification identity."""

from .correlation import same_run


def summarize_notifications(run, events):
    groups = {}
    ungrouped = 0
    ignored = 0
    posted = 0
    removed = 0

    for event in events:
        if not isinstance(event, dict):
            ignored += 1
            continue

        kind = event.get("event")

        if kind not in {
            "notification_posted",
            "notification_removed"
        }:
            continue

        if not same_run(run, event):
            ignored += 1
            continue

        if kind == "notification_posted":
            posted += 1
        else:
            removed += 1

        key = event.get("notificationKey")

        if not isinstance(key, str) or not key.strip():
            ungrouped += 1
            continue

        group = groups.setdefault(key, {
            "posted_callbacks": 0,
            "removed_callbacks": 0
        })

        if kind == "notification_posted":
            group["posted_callbacks"] += 1
        else:
            group["removed_callbacks"] += 1

    return {
        "posted_callbacks": posted,
        "removed_callbacks": removed,
        "unique_posted_notification_keys": sum(
            group["posted_callbacks"] > 0
            for group in groups.values()
        ),
        "repeated_posted_callbacks": sum(
            max(0, group["posted_callbacks"] - 1)
            for group in groups.values()
        ),
        "ungrouped_callbacks": ungrouped,
        "ignored_records": ignored,
        "attributed_package": run.get("package"),
        "attribution_method": "listener_package_filter",
        "actual_posting_actor": "unknown",
        "limitations": [
            "Notification keys identify notification slots, not FCM deliveries.",
            "Repeated callbacks may represent updates or reused identities.",
            "Package attribution does not establish the actual posting actor.",
            "Notification posting does not establish FCM origin."
        ]
    }
