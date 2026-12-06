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


    def test_valid_synthetic_plaintext_experiment(self):
        message_id = "synthetic-" + "a" * 32

        self.run["synthetic_variant"] = "plaintext"
        self.run["synthetic_message_id"] = message_id
        self.receipt["extras"]["google.message_id"] = message_id

        result = self.evaluate()

        self.assertEqual(result["label"], "Potential exposure")
        self.assertEqual(
            result["measurement_quality"], "complete_within_scope"
        )
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["confirmed_fields"], [])
        self.assertEqual(result["fcm_payloads"], 0)
        self.assertEqual(result["marker_in_payload"], [])

        self.assertEqual(
            result["potential_exposure_fields"],
            ["message_body", "sender"]
        )

        fields = result["field_findings"]

        self.assertEqual(
            fields["sender"]["notification_hits"],
            [{"field": "title", "form": "plain"}]
        )

        self.assertEqual(
            fields["message_body"]["notification_hits"],
            [{"field": "text", "form": "plain"}]
        )

    def test_legacy_routing_id_compatibility(self):
        result = self.evaluate()

        self.assertEqual(result["label"], "Potential exposure")

        self.assertIn(
            "Legacy synthetic routing ID contains the body marker.",
            result["limitations"]
        )


    def test_invalid_injection_receipts(self):
        cases = {
            "missing receipt":
                lambda t: setattr(t, "receipt", None),

            "wrong injected value":
                lambda t: t.receipt["extras"].update(text="wrong"),

            "foreign receipt":
                lambda t: t.receipt.update(run_id="another_run"),

            "routing ID mismatch":
                lambda t: t.run.update(
                    synthetic_message_id="synthetic-" + "a" * 32
                ),

            "marker in routing ID":
                lambda t: t.run.update(
                    synthetic_message_id="synthetic-" + t.body
                )
        }

        for case, mutate in cases.items():
            with self.subTest(case=case):
                self.setUp()
                mutate(self)

                self.assertEqual(
                    self.evaluate()["label"], "Inconclusive"
                )


    def test_notification_outside_device_window(self):
        for second in (8, 32):
            with self.subTest(second=second):
                self.setUp()
                self.notes[1]["timestamp"] = self.ts(second)

                self.assertEqual(
                    self.evaluate()["label"], "Inconclusive"
                )


    def test_no_notification(self):
        self.notes.pop()
        self.assertEqual(self.evaluate()["label"], "Inconclusive")

    def test_one_field_propagated(self):
        self.notes[1]["title"] = "Generic title"
        self.assertEqual(
            self.evaluate()["potential_exposure_fields"],
            ["message_body"]
        )


    def test_incomplete_synthetic_measurement(self):
        cases = {
            "missing lifecycle":
                lambda t: t.events.pop(),

            "agent failure":
                lambda t: t.run["errors"].append("Agent failure"),

            "missing device window":
                lambda t: t.run.pop("device_notification_window"),

            "invalid device window":
                lambda t: t.run["device_notification_window"].update(
                    end_epoch_exclusive=0
                )
        }

        for case, mutate in cases.items():
            with self.subTest(case=case):
                self.setUp()
                mutate(self)

                self.assertEqual(
                    self.evaluate()["label"], "Inconclusive"
                )

    def test_static_identity_mismatch(self):
        self.run["environment"]["base_apk_sha256"] = "different"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")


    def test_foreign_notification(self):
        self.notes[1]["package"] = "com.example.other"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")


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


    def test_minimal_variant_rejects_unexpected_body(self):
        for location in ("receipt", "notification"):
            with self.subTest(location=location):
                self.setUp()
                self.make_minimal()

                if location == "receipt":
                    self.receipt["extras"]["text"] = self.body
                else:
                    self.notes[1]["text"] = self.body

                self.assertEqual(
                    self.evaluate()["label"], "Inconclusive"
                )


    def test_unknown_variant(self):
        self.run["synthetic_variant"] = "unknown"

        self.assertEqual(
            self.evaluate()["label"], "Inconclusive"
        )


    def test_reject_live_mode(self):
        self.run["delivery_mode"] = "live"
        self.assertEqual(self.evaluate()["label"], "Inconclusive")


if __name__ == "__main__":
    unittest.main()
