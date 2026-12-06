import unittest
from auditor.correlation import timestamp

from auditor.contract import build_evidence_plan
from auditor.synthetic_findings import evaluate_synthetic


class SyntheticTests(unittest.TestCase):

    def setUp(self):

        self.run = {
            **build_evidence_plan(
                "synthetic",
                {
                    "message_body": "content",
                    "sender": "metadata"
                }
            ),
            "run_id": "synthetic_test",
            "package": "com.sfgg.pushtest",
            "status": "synthetic_observed",
            "errors": [],
            "listener_ready": True,
            "synthetic_agent_loaded": True,
            "observation_started_at": self.ts(10),
            "observation_finished_at": self.ts(30),
            "finished_at": self.ts(35),
            "device_notification_window": {
                "start_epoch_inclusive":
                    int(timestamp(self.ts(12)).timestamp()),
                "end_epoch_exclusive":
                    int(timestamp(self.ts(30)).timestamp()) + 1,
                "resolution_seconds": 1,
                "clock_source": "android_device_utc"
            },
            "environment": {
                "base_apk_sha256": "test_hash"
            },
            "static_guidance": {
                "base_apk_sha256": "test_hash",
                "candidate_keys": ["text", "sender"],
                "selected_fields": {
                    "message_body": "text",
                    "sender": "sender"
                }
            }
        }

        self.body = self.run["marker"]
        self.sender = self.run["planted_values"]["sender"]["value"]

        self.identity = {
            "run_id": self.run["run_id"],
            "package": self.run["package"]
        }

        self.receipt = {
            **self.identity,
            "event": "synthetic_injected",
            "delivery_mode": "synthetic",
            "planted_value": self.body,
            "entrypoint":
                "FirebaseMessagingService.handleIntent",
            "injection_started_at": self.ts(12),
            "injection_completed_at": self.ts(15),
            "extras": {
                "text": self.body,
                "sender": self.sender,
                "google.message_id": "synthetic-" + self.body
            }
        }

        self.events = [
            self.event("synthetic_listener_ready", 5),
            self.event("synthetic_injection_started", 11),
            self.event("synthetic_injection_completed", 16),
            self.event("synthetic_observation_finished", 31)
        ]

        self.notes = [
            self.event("listener_ready", 4),
            {
                **self.event("notification_posted", 18),
                "title": self.sender,
                "text": self.body
            }
        ]

    @staticmethod
    def ts(second):
        return f"2026-12-06T20:00:{second:02d}+00:00"

    def event(self, name, second):
        return {
            **self.identity,
            "event": name,
            "timestamp": self.ts(second)
        }

    def evaluate(self):
        return evaluate_synthetic(
            self.run,
            self.receipt,
            self.events,
            self.notes
        )

    def test_positive_propagation(self):
        result = self.evaluate()
        self.assertEqual(result["label"], "Potential exposure")
        self.assertEqual(
            result["potential_exposure_fields"],
            ["message_body", "sender"]
        )

    def test_never_confirmed_live_exposure(self):
        result = self.evaluate()
        self.assertEqual(result["confirmed_fields"], [])
        self.assertEqual(result["fcm_payloads"], 0)
        self.assertEqual(result["marker_in_payload"], [])

    def test_field_mapping(self):
        fields = self.evaluate()["field_findings"]
        self.assertEqual(
            fields["sender"]["notification_hits"][0]["field"],
            "title"
        )
        self.assertEqual(
            fields["message_body"]["notification_hits"][0]["field"],
            "text"
        )

    def test_missing_receipt(self):
        self.receipt = None
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_wrong_injected_value(self):
        self.receipt["extras"]["text"] = "wrong"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_foreign_receipt(self):
        self.receipt["run_id"] = "another_run"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_notification_before_injection(self):
        self.notes[1]["timestamp"] = self.ts(8)
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_notification_after_window(self):
        self.notes[1]["timestamp"] = self.ts(32)
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_no_notification(self):
        self.notes.pop()
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_one_field_propagated(self):
        self.notes[1]["title"] = "Generic title"
        self.assertEqual(
            self.evaluate()["potential_exposure_fields"],
            ["message_body"]
        )

    def test_missing_lifecycle(self):
        self.events.pop()
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_static_identity_mismatch(self):
        self.run["environment"]["base_apk_sha256"] = "different"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_collection_failure(self):
        self.run["errors"].append("Agent failure")
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_foreign_notification(self):
        self.notes[1]["package"] = "com.example.other"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_missing_device_window(self):
        del self.run["device_notification_window"]
        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_invalid_device_window(self):
        window = self.run["device_notification_window"]
        window["end_epoch_exclusive"] = (
            window["start_epoch_inclusive"] - 1
        )
        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_independent_clock_domains(self):
        # Android runs nine seconds behind the host.
        window = self.run["device_notification_window"]
        window["start_epoch_inclusive"] -= 9
        window["end_epoch_exclusive"] -= 9

        self.notes[0]["timestamp"] = (
            "2026-12-06T19:59:55+00:00"
        )
        self.notes[1]["timestamp"] = self.ts(9)

        self.assertEqual(
            self.evaluate()["label"], "Potential exposure"
        )

    def make_minimal(self):
        self.run["synthetic_variant"] = "minimal"
        del self.receipt["extras"]["text"]
        self.notes[1]["text"] = "Generic notification"

    def test_minimal_variant(self):
        self.make_minimal()

        result = self.evaluate()

        self.assertEqual(
            result["label"], "Potential exposure"
        )

        self.assertEqual(
            result["potential_exposure_fields"], ["sender"]
        )

        self.assertEqual(
            result["field_findings"]["message_body"]["finding"],
            "omitted_by_design"
        )

    def test_minimal_receipt_contains_unexpected_body(self):
        self.make_minimal()
        self.receipt["extras"]["text"] = self.body

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_omitted_marker_unexpectedly_observed(self):
        self.make_minimal()
        self.notes[1]["text"] = self.body

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_unknown_variant(self):
        self.run["synthetic_variant"] = "unknown"

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_plaintext_variant_unchanged(self):
        self.run["synthetic_variant"] = "plaintext"

        self.assertEqual(
            self.evaluate()["potential_exposure_fields"],
            ["message_body", "sender"]
        )

    def test_independent_routing_id(self):
        message_id = "synthetic-" + "a" * 32
        self.run["synthetic_message_id"] = message_id
        self.receipt["extras"]["google.message_id"] = message_id

        self.assertEqual(
            self.evaluate()["label"], "Potential exposure"
        )

    def test_routing_id_mismatch(self):
        self.run["synthetic_message_id"] = (
            "synthetic-" + "a" * 32
        )

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_marker_in_routing_id_rejected(self):
        message_id = "synthetic-" + self.body

        self.run["synthetic_message_id"] = message_id
        self.receipt["extras"]["google.message_id"] = message_id

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )

    def test_reject_live_mode(self):
        self.run["delivery_mode"] = "live"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")


if __name__ == "__main__":
    unittest.main()
