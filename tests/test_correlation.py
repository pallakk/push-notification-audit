import unittest

from copy import deepcopy

from auditor.contract import build_evidence_plan
from auditor.correlation import (
    normalize_fcm_id,
    correlate_controlled,
)


class CorrelationTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan(fields={
            "message_body": "content",
            "sender": "metadata"
        })

        self.run.update({
            "run_id": "correlation_test",
            "package": "com.sfgg.pushtest",
            "observation_started_at":
                "2026-12-06T19:00:00Z"
        })

        self.receipt = {
            "schema_version": 3,
            "run_id": self.run["run_id"],
            "package": self.run["package"],
            "delivery_mode": "live",
            "method": "controlled_fcm_send",
            "status": "accepted",
            "message_id": "projects/test/messages/12345",
            "prepared_at": "2026-12-06T19:00:01Z",
            "confirmed_at": "2026-12-06T19:00:03Z",
            "placements": deepcopy(
                self.run["planted_values"]
            )
        }

        self.event = {
            "run_id": self.run["run_id"],
            "package": self.run["package"],
            "event": "fcm_payload",
            "delivery_mode": "live",
            "instrumentation_source": "firebase_sdk_handle_intent",
            "timestamp": "2026-12-06T19:00:04Z",
            "payload": {
                "action":
                    "com.google.android.c2dm.intent.RECEIVE",
                "extras": {
                    "google.message_id": "12345"
                }
            }
        }

    def correlate(self, events):
        return correlate_controlled(
            self.run, self.receipt, events
        )

    def test_normalize_message_id(self):
        self.assertEqual(
            normalize_fcm_id(
                "projects/test/messages/12345"
            ),
            "12345"
        )
        self.assertEqual(
            normalize_fcm_id("12345"), "12345"
        )
        self.assertIsNone(normalize_fcm_id(""))
        self.assertIsNone(
            normalize_fcm_id("invalid/path")
        )

    def test_correct_message_selected(self):
        unrelated = deepcopy(self.event)
        unrelated["payload"]["extras"][
            "google.message_id"
        ] = "98765"

        matches, problems = self.correlate([
            unrelated, self.event
        ])

        self.assertEqual(matches, [self.event])
        self.assertEqual(problems, [])

    def test_no_matching_message(self):
        self.event["payload"]["extras"][
            "google.message_id"
        ] = "98765"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_wrong_run_rejected(self):
        self.event["run_id"] = "another_run"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_wrong_package_rejected(self):
        self.event["package"] = "com.discord"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_synthetic_event_rejected(self):
        self.event["delivery_mode"] = "synthetic"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_missing_receipt(self):
        matches, problems = correlate_controlled(
            self.run, None, [self.event]
        )

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_receipt_marker_mismatch(self):
        self.receipt["placements"]["message_body"][
            "value"
        ] = "WRONG_MARKER"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_old_event_rejected(self):
        self.event["timestamp"] = (
            "2026-12-06T18:59:59Z"
        )

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_arrival_before_acceptance_allowed(self):
        self.event["timestamp"] = (
            "2026-12-06T19:00:02Z"
        )

        matches, problems = self.correlate([self.event])

        self.assertEqual(matches, [self.event])
        self.assertFalse(problems)

    def test_non_receive_intent_rejected(self):
        self.event["payload"]["action"] = "unrelated"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)

    def test_unaccepted_receipt_rejected(self):
        self.receipt["status"] = "prepared"

        matches, problems = self.correlate([self.event])

        self.assertFalse(matches)
        self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main()
