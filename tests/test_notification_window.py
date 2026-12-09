"""Notification evidence must be scoped to the observation window.

Run boundaries and SDK payloads use the host clock. Notifications use the
Android device clock. These tests check that the two are never compared
directly and that out-of-window notifications cannot support a finding.
"""

import unittest
from copy import deepcopy
from datetime import datetime, timezone

from auditor.contract import build_evidence_plan
from auditor.correlation import (
    NOTIFICATION_CLOCK_TOLERANCE_SECONDS,
    notification_window,
    scope_notifications,
)
from auditor.findings import evaluate_controlled
from auditor.third_party import evaluate_third_party

HOST_START = datetime(2026, 12, 6, 20, 0, 0, tzinfo=timezone.utc)
HOST_END = datetime(2026, 12, 6, 20, 1, 0, tzinfo=timezone.utc)


def iso(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def posted(ts, **fields):
    return {"event": "notification_posted", "timestamp": ts, **fields}


class NotificationWindowTests(unittest.TestCase):

    def scope(self, run, rows):
        return scope_notifications(run, rows, HOST_START, HOST_END)

    def test_offset_is_applied_not_raw_comparison(self):
        # Device clock 5 minutes ahead. A notification at host-time 20:00:30
        # read raw from the device would be 5 minutes before the experiment.
        run = {"device_clock_offset_seconds": 300}
        on_time = posted("2026-12-06T20:05:30Z")
        raw_host_time = posted("2026-12-06T20:00:30Z")

        inside, outside, report, problems, _ = self.scope(run, [on_time, raw_host_time])

        self.assertEqual(inside, [on_time])
        self.assertEqual(outside, [raw_host_time])
        self.assertEqual(report["method"], "host_window_plus_device_clock_offset")
        self.assertEqual(problems, [])

    def test_negative_offset(self):
        run = {"device_clock_offset_seconds": -120}
        inside, outside, *_ = self.scope(run, [posted("2026-12-06T19:58:30Z")])

        self.assertEqual(len(inside), 1)
        self.assertEqual(outside, [])

    def test_tolerance_boundary(self):
        run = {"device_clock_offset_seconds": 0}
        tol = NOTIFICATION_CLOCK_TOLERANCE_SECONDS
        start = HOST_START.timestamp()
        end = HOST_END.timestamp()

        at_edge = posted(iso(start - tol))
        too_early = posted(iso(start - tol - 0.5))
        end_edge = posted(iso(end + tol))
        too_late = posted(iso(end + tol + 0.5))

        inside, outside, *_ = self.scope(run, [at_edge, too_early, end_edge, too_late])

        self.assertEqual(inside, [at_edge, end_edge])
        self.assertEqual(outside, [too_early, too_late])

    def test_explicit_device_window_preferred_over_offset(self):
        run = {
            # Offset would put the window around 20:00; explicit window is later.
            "device_clock_offset_seconds": 0,
            "device_notification_window": {
                "clock_source": "android_device_utc",
                "resolution_seconds": 1,
                "start_epoch_inclusive": int(HOST_START.timestamp()) + 600,
                "end_epoch_exclusive": int(HOST_END.timestamp()) + 600,
            },
        }
        late = posted("2026-12-06T20:10:30Z")

        inside, _, report, *_ = self.scope(run, [late])

        self.assertEqual(inside, [late])
        self.assertEqual(report["method"], "device_notification_window")

    def test_invalid_device_window_is_a_problem(self):
        for bad in (
            {"clock_source": "host_utc", "resolution_seconds": 1,
             "start_epoch_inclusive": 10, "end_epoch_exclusive": 20},
            {"clock_source": "android_device_utc", "resolution_seconds": 1,
             "start_epoch_inclusive": 20, "end_epoch_exclusive": 10},
            {"clock_source": "android_device_utc"},
            "not a dict",
        ):
            with self.subTest(window=bad):
                window, problem = notification_window(
                    {"device_notification_window": bad}, HOST_START, HOST_END)
                self.assertIsNone(window)
                self.assertEqual(problem, "Invalid device notification window")

    def test_invalid_offset_is_a_problem(self):
        for bad in (True, "3.5", float("nan"), 10**6):
            with self.subTest(offset=bad):
                window, problem = notification_window(
                    {"device_clock_offset_seconds": bad}, HOST_START, HOST_END)
                self.assertIsNone(window)
                self.assertEqual(problem, "Invalid device clock offset")

    def test_no_clock_information_keeps_notifications_with_limitation(self):
        note = posted("2026-12-06T23:00:00Z")

        inside, outside, report, problems, limits = self.scope({}, [note])

        self.assertEqual(inside, [note])
        self.assertEqual(outside, [])
        self.assertEqual(report["method"], "not_checked")
        self.assertEqual(report["inside_window"], 0)
        self.assertEqual(report["unchecked"], 1)
        self.assertEqual(problems, [])
        self.assertEqual(len(limits), 1)

    def test_invalid_notification_timestamps(self):
        run = {"device_clock_offset_seconds": 0}
        rows = [
            posted("not a time"),
            posted("2026-12-06T20:00:30"),     # no timezone
            posted(None),
        ]

        inside, outside, report, problems, _ = self.scope(run, rows)

        self.assertEqual((inside, outside), ([], []))
        self.assertEqual(report["invalid_timestamp"], 3)
        self.assertIn("Invalid notification timestamp", problems)

    def test_lifecycle_events_are_not_counted(self):
        run = {"device_clock_offset_seconds": 0}
        rows = [
            {"event": "listener_ready", "timestamp": "2026-12-06T19:00:00Z"},
            {"event": "notification_removed", "timestamp": "2026-12-06T19:00:00Z"},
        ]

        inside, outside, report, problems, _ = self.scope(run, rows)

        self.assertEqual((inside, outside, problems), ([], [], []))
        self.assertEqual(report["posted"], 0)


class ThirdPartyWindowTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan()
        self.run.update({
            "run_id": "window_test",
            "package": "com.example.chat",
            "status": "fcm_observed",
            "errors": [],
            "coverage_gap": False,
            "both_collectors_ready": True,
            "observation_started_at": "2026-12-06T20:00:00Z",
            "finished_at": "2026-12-06T20:01:01Z",
            "device_clock_offset_seconds": 3.5,
        })
        self.marker = self.run["marker"]

        self.fcm = [
            self.event("hook_ready", "2026-12-06T19:59:58Z"),
            self.event(
                "fcm_payload", "2026-12-06T20:00:10Z",
                delivery_mode="live",
                instrumentation_source="firebase_sdk_handle_intent",
                payload={
                    "action": "com.google.android.c2dm.intent.RECEIVE",
                    "extras": {"message_content": self.marker},
                },
            ),
            self.event("observation_finished", "2026-12-06T20:01:00Z"),
        ]
        # Device time = host time + 3.5 s.
        self.notifications = [
            self.event("listener_ready", "2026-12-06T20:00:00Z"),
            self.event("notification_posted", "2026-12-06T20:00:13.500000Z",
                       text=self.marker),
        ]

    def event(self, kind, ts, **fields):
        return {"run_id": self.run["run_id"], "package": self.run["package"],
                "event": kind, "timestamp": ts, **fields}

    def report(self):
        return evaluate_third_party(self.run, self.fcm, self.notifications)

    def alert_fields(self, report):
        return report["field_findings"]["message_body"]["notification_hits"]

    def test_in_window_notification_supports_finding(self):
        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "complete_within_scope")
        self.assertEqual(self.alert_fields(r), [{"field": "text", "form": "plain"}])
        self.assertEqual(r["notification_window"]["inside_window"], 1)

    def test_marker_notification_before_experiment_is_excluded(self):
        self.notifications[1]["timestamp"] = "2026-12-06T19:55:00Z"

        r = self.report()

        # Payload evidence still confirms exposure; quality drops.
        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")
        self.assertEqual(self.alert_fields(r), [])
        self.assertIn("Marker notification outside observation window", r["problems"])

    def test_marker_notification_after_observation_is_excluded(self):
        self.notifications[1]["timestamp"] = "2026-12-06T20:01:30Z"

        r = self.report()

        self.assertEqual(self.alert_fields(r), [])
        self.assertIn("Marker notification outside observation window", r["problems"])

    def test_unrelated_old_notification_is_ignored(self):
        self.notifications.append(self.event(
            "notification_posted", "2026-12-06T19:30:00Z", text="Yesterday's alert"))

        r = self.report()

        self.assertEqual(r["measurement_quality"], "complete_within_scope")
        self.assertEqual(r["notification_window"]["outside_window"], 1)

    def test_raw_host_time_would_be_wrong(self):
        # Without the offset this notification (device 20:01:03) is after
        # host end 20:01:00 plus tolerance; with it, it is inside.
        self.notifications[1]["timestamp"] = "2026-12-06T20:01:03Z"

        r = self.report()

        self.assertEqual(self.alert_fields(r), [{"field": "text", "form": "plain"}])

    def test_historical_run_without_offset(self):
        del self.run["device_clock_offset_seconds"]
        self.notifications[1]["timestamp"] = "2026-12-06T23:00:00Z"

        r = self.report()

        self.assertEqual(r["measurement_quality"], "complete_within_scope")
        self.assertEqual(self.alert_fields(r), [{"field": "text", "form": "plain"}])
        self.assertEqual(r["notification_window"]["method"], "not_checked")
        self.assertTrue(any("not checked" in note for note in r["limitations"]))

    def test_invalid_notification_timestamp(self):
        self.notifications[1]["timestamp"] = "garbage"

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")
        self.assertIn("Invalid notification timestamp", r["problems"])


class ControlledWindowTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan()
        self.run.update({
            "run_id": "controlled_window",
            "package": "com.sfgg.pushtest",
            "status": "fcm_observed",
            "errors": [],
            "coverage_gap": False,
            "both_collectors_ready": True,
            "observation_started_at": "2026-12-06T19:00:00Z",
            "finished_at": "2026-12-06T19:01:01Z",
            "device_clock_offset_seconds": 0,
        })
        self.body = self.run["marker"]
        self.receipt = {
            "schema_version": 3,
            "run_id": self.run["run_id"],
            "package": self.run["package"],
            "delivery_mode": "live",
            "method": "controlled_fcm_send",
            "sender_mode": "leaky",
            "status": "accepted",
            "message_id": "projects/test/messages/123",
            "prepared_at": "2026-12-06T19:00:01Z",
            "confirmed_at": "2026-12-06T19:00:02Z",
            "placements": deepcopy(self.run["planted_values"]),
        }
        for spec in self.receipt["placements"].values():
            spec["representation"] = "plaintext"

        self.fcm = [
            self.event("hook_ready"),
            self.event(
                "fcm_payload",
                delivery_mode="live",
                instrumentation_source="firebase_sdk_handle_intent",
                payload={
                    "action": "com.google.android.c2dm.intent.RECEIVE",
                    "extras": {"google.message_id": "123", "text": self.body},
                },
            ),
            self.event("observation_finished", timestamp="2026-12-06T19:01:00Z"),
        ]
        self.notifications = [
            self.event("listener_ready"),
            self.event("notification_posted", text=self.body),
        ]

    def event(self, name, **kwargs):
        return {"event": name, "run_id": self.run["run_id"],
                "package": self.run["package"],
                "timestamp": "2026-12-06T19:00:03Z", **kwargs}

    def report(self):
        return evaluate_controlled(self.run, self.receipt, self.fcm, self.notifications)

    def test_in_window_notification_counted(self):
        r = self.report()

        self.assertEqual(r["measurement_quality"], "complete_within_scope")
        self.assertTrue(r["field_findings"]["message_body"]["notification_hits"])

    def test_notification_before_experiment_excluded(self):
        self.notifications[1]["timestamp"] = "2026-12-06T18:50:00Z"

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")
        self.assertEqual(r["field_findings"]["message_body"]["notification_hits"], [])
        self.assertIn("Marker notification outside observation window", r["problems"])

    def test_notifications_kept_when_receipt_missing(self):
        # A later failure must not silently discard in-window notification evidence.
        self.receipt = None

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")
        self.assertTrue(r["field_findings"]["message_body"]["notification_hits"])
        self.assertEqual(r["notification_window"]["inside_window"], 1)


if __name__ == "__main__":
    unittest.main()


class TruncationTests(ThirdPartyWindowTests):
    """Reuses the third-party setup; only adds truncation cases."""

    def test_truncated_payload_lowers_quality_but_keeps_finding(self):
        self.fcm[1]["payload"]["truncated"] = True

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")
        self.assertIn("Payload capture truncated", r["problems"])

    def test_controlled_truncated_payload(self):
        c = ControlledWindowTests("test_in_window_notification_counted")
        c.setUp()
        c.fcm[1]["payload"]["truncated"] = True

        r = c.report()

        self.assertEqual(r["measurement_quality"], "partial")
        self.assertIn("Payload capture truncated", r["problems"])
