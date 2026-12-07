import unittest
from copy import deepcopy

from auditor.contract import build_evidence_plan
from auditor.findings import evaluate_controlled


class FindingsTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan(fields={
            "message_body": "content",
            "sender": "metadata"
        })

        self.run.update({
            "run_id": "test_findings",
            "package": "com.sfgg.pushtest",
            "status": "fcm_observed",
            "errors": [],
            "coverage_gap": False,
            "both_collectors_ready": True,
            "observation_started_at":
                "2026-12-06T19:00:00Z",
            "finished_at":
                "2026-12-06T19:01:01Z"
        })

        self.body = self.run["planted_values"]["message_body"]["value"]
        self.sender = self.run["planted_values"]["sender"]["value"]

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
            "placements": deepcopy(
                self.run["planted_values"]
            )
        }

        for spec in self.receipt["placements"].values():
            spec["representation"] = "plaintext"

        self.payload = self.event(
            "fcm_payload",
            delivery_mode="live",
            instrumentation_source="firebase_sdk_handle_intent",
            payload={
                "action":
                    "com.google.android.c2dm.intent.RECEIVE",
                "extras": {
                    "google.message_id": "123",
                    "text": self.body,
                    "sender": self.sender
                }
            }
        )

        self.fcm = [
            self.event("hook_ready"),
            self.payload,
            self.event(
                "observation_finished",
                timestamp="2026-12-06T19:01:00Z"
            )
        ]

        self.notifications = [
            self.event("listener_ready"),
            self.event(
                "notification_posted",
                title=self.sender,
                text=self.body
            )
        ]

    def event(self, name, **kwargs):
        result = {
            "event": name,
            "run_id": self.run["run_id"],
            "package": self.run["package"],
            "timestamp": "2026-12-06T19:00:03Z"
        }

        result.update(kwargs)
        return result

    def report(self):
        return evaluate_controlled(
            self.run,
            self.receipt,
            self.fcm,
            self.notifications
        )

    def test_plaintext_content_and_metadata(self):
        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(
            r["measurement_quality"],
            "complete_within_scope"
        )
        self.assertEqual(
            set(r["confirmed_fields"]),
            {"message_body", "sender"}
        )

    def test_encrypted_body_plaintext_sender(self):
        self.receipt["sender_mode"] = "encrypted"

        self.receipt["placements"]["message_body"][
            "representation"
        ] = "encrypted"

        extras = self.payload["payload"]["extras"]

        del extras["text"]
        extras["ciphertext"] = "EXAMPLE_CIPHERTEXT"

        r = self.report()
        fields = r["field_findings"]

        self.assertEqual(
            fields["message_body"]["finding"],
            "not_observed"
        )

        self.assertTrue(
            fields["message_body"]["notification_hits"]
        )

        self.assertEqual(
            fields["sender"]["finding"],
            "confirmed_exposure"
        )

    def test_sync_omitted_fields(self):
        self.receipt["sender_mode"] = "sync"

        for spec in self.receipt["placements"].values():
            spec["representation"] = "omitted"

        self.payload["payload"]["extras"] = {
            "google.message_id": "123",
            "msg_id": "example-identifier"
        }

        self.notifications = [
            self.event("listener_ready")
        ]

        r = self.report()

        self.assertEqual(r["label"], "No exposure observed")

        self.assertTrue(all(
            spec["finding"] == "omitted_by_design"
            for spec in r["field_findings"].values()
        ))

    def test_unrelated_message_rejected(self):
        self.payload["payload"]["extras"][
            "google.message_id"
        ] = "999"

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")
        self.assertEqual(r["correlated_payloads"], 0)

    def test_positive_evidence_survives_coverage_gap(self):
        self.run["coverage_gap"] = True

        self.fcm.append(
            self.event("coverage_gap")
        )

        r = self.report()

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(
            r["measurement_quality"], "partial"
        )

    def test_partial_coverage_prevents_negative_claim(self):
        self.run["coverage_gap"] = True

        del self.payload["payload"]["extras"]["text"]

        r = self.report()

        self.assertEqual(
            r["field_findings"]["message_body"]["finding"],
            "undetermined"
        )

        self.assertEqual(
            r["field_findings"]["sender"]["finding"],
            "confirmed_exposure"
        )

    def test_notification_only_inconclusive(self):
        self.fcm.remove(self.payload)

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")

        self.assertTrue(
            r["field_findings"]["message_body"][
                "notification_hits"
            ]
        )

    def test_missing_acceptance_receipt(self):
        self.receipt = None

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")

    def test_outside_observation_window_rejected(self):
        self.payload["timestamp"] = (
            "2026-12-06T19:02:00Z"
        )

        r = self.report()

        self.assertEqual(r["correlated_payloads"], 0)
        self.assertEqual(r["label"], "Inconclusive")

    def test_malformed_evidence_degrades_quality(self):
        self.fcm.append(
            {"event": "unreadable_line"}
        )

        r = self.report()

        self.assertEqual(
            r["measurement_quality"], "partial"
        )

    def test_wrong_representation_rejected(self):
        self.receipt["placements"]["message_body"][
            "representation"
        ] = "omitted"

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")

    def test_synthetic_payload_cannot_confirm_exposure(self):
        self.payload["delivery_mode"] = "synthetic"

        r = self.report()

        self.assertEqual(r["label"], "Inconclusive")

    def test_encoded_marker_detected(self):
        import base64

        self.payload["payload"]["extras"]["text"] = (
            base64.b64encode(self.body.encode()).decode()
        )

        r = self.report()

        self.assertEqual(
            r["field_findings"]["message_body"][
                "payload_hits"
            ][0]["form"],
            "base64"
        )


if __name__ == "__main__":
    unittest.main()
