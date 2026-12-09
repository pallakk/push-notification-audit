"""Shared collection checks and evidence scoping for live third-party runs.

Used by both the exact-marker evaluator (third_party.py) and the
generalized evaluator (generalized.py), so both apply exactly the same
identity, readiness, chronology, provenance and window rules.
"""

import re
from dataclasses import dataclass, field

from .contract import SCHEMA_VERSION
from .correlation import same_run, scope_notifications, timestamp
from .instrumentation import is_primary_firebase_observation

PACKAGE_PATTERN = r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+"

BAD_EVENTS = {
    "attach_error", "coverage_gap", "script_error",
    "hook_error", "parse_error", "listener_disconnected",
}


@dataclass
class LiveObservation:
    start: object
    end: object
    problems: list = field(default_factory=list)
    fcm: list = field(default_factory=list)
    notifications: list = field(default_factory=list)
    eligible_payloads: list = field(default_factory=list)   # primary, in window
    candidates: list = field(default_factory=list)          # secondary, in window
    notifications_inside: list = field(default_factory=list)
    notifications_outside: list = field(default_factory=list)
    window_report: dict = field(default_factory=dict)
    window_limitations: list = field(default_factory=list)

    @property
    def window_checked(self):
        return self.window_report.get("method") != "not_checked"


def check_third_party_identity(run):
    if (
        run.get("schema_version") != SCHEMA_VERSION
        or run.get("delivery_mode") != "live"
        or not isinstance(run.get("package"), str)
        or not re.fullmatch(PACKAGE_PATTERN, run["package"])
        or run["package"] == "com.sfgg.pushtest"
    ):
        raise ValueError("Unsupported third-party experiment")

    if not run.get("run_id"):
        raise ValueError("Missing run identity")


def observe_live(run, fcm, notifications):
    """Apply collection checks and split evidence into scoped groups.

    Raises ValueError for chronology that makes evaluation impossible.
    Everything else is recorded as a problem.
    """
    problems = []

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
    alert_kinds = {e.get("event") for e in notifications}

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
    capabilities = [e for e in fcm if e.get("event") == "instrumentation_capabilities"]
    if capabilities and not any(e.get("primary_hook_available") is True for e in capabilities):
        problems.append("No supported primary Firebase hook was available")
    if "listener_ready" not in alert_kinds:
        problems.append("Notification listener readiness missing")
    if BAD_EVENTS & (fcm_kinds | alert_kinds):
        problems.append("Instrumentation failure recorded")

    ends = [
        timestamp(e.get("timestamp"))
        for e in fcm if e.get("event") == "observation_finished"
    ]
    if ends:
        end = min(ends)
        if not start <= end <= finished:
            raise ValueError("Invalid observation boundary")
    else:
        end = finished
        problems.append("Observation completion missing")

    eligible = []
    for event in fcm:
        # Secondary candidates must never establish
        # genuine FCM content exposure on their own.
        if event.get("event") != "fcm_payload":
            continue
        if (
            event.get("delivery_mode") != "live"
            or not is_primary_firebase_observation(
                event.get("instrumentation_source"), event.get("payload")
            )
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
        if not isinstance(payload.get("extras"), dict):
            problems.append("Malformed SDK extras")
            continue
        # The Frida agent caps captured fields; a truncated capture may
        # miss fields, so the measurement is incomplete (not invalid).
        if payload.get("truncated") is True:
            problems.append("Payload capture truncated")
        eligible.append(event)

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

    inside, outside, report, window_problems, window_limits = (
        scope_notifications(run, notifications, start, end)
    )
    problems.extend(window_problems)

    return LiveObservation(
        start=start, end=end, problems=problems, fcm=fcm,
        notifications=notifications, eligible_payloads=eligible,
        candidates=candidates, notifications_inside=inside,
        notifications_outside=outside, window_report=report,
        window_limitations=window_limits,
    )
