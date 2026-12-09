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


    def test_valid_discord_content_exposure(self):
        self.payload["payload"]["extras"]["user_username"] = (
            "example_username"
        )

        report = self.report()

        self.assertEqual(report["label"], "Confirmed exposure")
        self.assertEqual(
            report["confirmed_fields"], ["message_body"]
        )
        self.assertFalse(report["sender_acceptance_verified"])

        self.assertEqual(
            {
                hit["field"]
                for hit in report["field_findings"][
                    "message_body"
                ]["payload_hits"]
            },
            {"message", "message_content"}
        )


    def test_uncorrelated_evidence_is_inconclusive(self):
        for case in ("unrelated", "notification_only", "secondary_only"):
            with self.subTest(case=case):
                self.setUp()

                if case == "unrelated":
                    self.payload["payload"]["extras"] = {
                        "google.message_id": "unrelated"
                    }
                elif case == "notification_only":
                    self.fcm.remove(self.payload)
                else:
                    self.payload.update(
                        event="fcm_bundle_candidate",
                        instrumentation_source="basebundle_keyset"
                    )

                self.assertEqual(
                    self.report()["label"], "Inconclusive"
                )


    def test_invalid_live_event_provenance(self):
        cases = [
            {"delivery_mode": "synthetic"},
            {"run_id": "another_run"},
            {"timestamp": "2026-12-06T20:02:00Z"}
        ]

        for changes in cases:
            with self.subTest(changes=changes):
                self.setUp()
                self.payload.update(changes)

                self.assertEqual(
                    self.report()["label"], "Inconclusive"
                )


    def test_positive_survives_coverage_gap(self):
        self.run["coverage_gap"] = True

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")


    def test_duplicate_message_identity(self):
        self.fcm.append(deepcopy(self.payload))

        r = self.report()

        self.assertEqual(r["correlated_payloads"], 2)
        self.assertEqual(r["correlated_message_ids"], 1)


    def test_generic_application(self):

        self.run["package"] = "org.example.messenger"

        for event in self.fcm + self.notifications:
            event["package"] = self.run["package"]

        report = self.report()

        self.assertEqual(
            report["label"], "Confirmed exposure"
        )

        self.assertEqual(
            report["package"], "org.example.messenger"
        )

    def test_generic_application_without_marker(self):

        self.run["package"] = "org.example.messenger"

        for event in self.fcm + self.notifications:
            event["package"] = self.run["package"]

        self.payload["payload"]["extras"] = {
            "message": "unrelated message"
        }

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_legacy_body_marker(self):

        marker = "FCM_AUDIT_BODY_1234567890ABCDEF"

        self.run["marker"] = marker
        self.run["planted_values"]["message_body"]["value"] = marker

        self.payload["payload"]["extras"] = {
            "message": marker
        }

        self.assertEqual(
            self.report()["label"], "Confirmed exposure"
        )


if __name__ == "__main__":
    unittest.main()
