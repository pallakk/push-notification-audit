import unittest
from copy import deepcopy

from auditor.contract import build_evidence_plan
from auditor.third_party import evaluate_third_party


class ThirdPartyTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan()

        self.run.update({
            "run_id": "discord_test",
            "package": "com.discord",
            "status": "fcm_observed",
            "errors": [],
            "coverage_gap": False,
            "both_collectors_ready": True,
            "observation_started_at":
                "2026-12-06T20:00:00Z",
            "finished_at":
                "2026-12-06T20:01:01Z"
        })

        self.marker = self.run["marker"]

        self.payload = self.event(
            "fcm_payload",
            delivery_mode="live",
            instrumentation_source="firebase_sdk_handle_intent",
            payload={
                "action":
                    "com.google.android.c2dm.intent.RECEIVE",
                "extras": {
                    "google.message_id": "example",
                    "message_content": self.marker,
                    "message": "Test: " + self.marker
                }
            }
        )

        self.fcm = [
            self.event("hook_ready"),
            self.payload,
            self.event(
                "observation_finished",
                timestamp="2026-12-06T20:01:00Z"
            )
        ]

        self.notifications = [
            self.event("listener_ready"),
            self.event(
                "notification_posted",
                text=self.marker
            )
        ]

    def event(self, kind, **kwargs):
        return {
            "run_id": self.run["run_id"],
            "package": self.run["package"],
            "event": kind,
            "timestamp": "2026-12-06T20:00:10Z",
            **kwargs
        }

    def report(self):
        return evaluate_third_party(
            self.run, self.fcm, self.notifications
        )

    def test_plaintext_content(self):
        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(
            r["confirmed_fields"], ["message_body"]
        )

        self.assertEqual(
            len(r["field_findings"]["message_body"]["payload_hits"]),
            2
        )

    def test_marker_absence_inconclusive(self):
        self.payload["payload"]["extras"] = {
            "google.message_id": "unrelated"
        }

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_notification_only_inconclusive(self):
        self.fcm.remove(self.payload)

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_secondary_only_inconclusive(self):
        self.payload["event"] = "fcm_bundle_candidate"

        self.payload["instrumentation_source"] = (
            "basebundle_keyset"
        )

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_synthetic_event_rejected(self):
        self.payload["delivery_mode"] = "synthetic"

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_foreign_event_rejected(self):
        self.payload["run_id"] = "another_run"

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_positive_survives_coverage_gap(self):
        self.run["coverage_gap"] = True

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")

    def test_outside_window_rejected(self):
        self.payload["timestamp"] = (
            "2026-12-06T20:02:00Z"
        )

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_metadata_not_automatically_confirmed(self):
        self.payload["payload"]["extras"][
            "user_username"
        ] = "example_username"

        self.assertEqual(
            self.report()["confirmed_fields"],
            ["message_body"]
        )

    def test_duplicate_message_identity(self):
        self.fcm.append(deepcopy(self.payload))

        r = self.report()

        self.assertEqual(r["correlated_payloads"], 2)
        self.assertEqual(r["correlated_message_ids"], 1)

    def test_sender_acceptance_not_claimed(self):
        self.assertFalse(
            self.report()["sender_acceptance_verified"]
        )


if __name__ == "__main__":
    unittest.main()
