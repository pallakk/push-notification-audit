import unittest

from auditor.coverage import summarize_sources


class CoverageTests(unittest.TestCase):

    def setUp(self):
        self.run = {
            "run_id": "coverage_test",
            "package": "com.sfgg.pushtest"
        }

    def event(self, secondary=False, message_id="123",
              value="example", truncated=False):

        return {
            **self.run,
            "delivery_mode": "live",
            "event": (
                "fcm_bundle_candidate" if secondary
                else "fcm_payload"
            ),
            "instrumentation_source": (
                "basebundle_keyset" if secondary
                else "firebase_sdk_handle_intent"
            ),
            "payload": {
                "extras": {
                    "google.message_id": message_id,
                    "text": value
                },
                "truncated": truncated
            }
        }

    def report(self, events):
        return summarize_sources(self.run, events)

    def test_two_sources_one_message(self):
        result = self.report([
            self.event(),
            self.event(secondary=True)
        ])

        self.assertEqual(result["primary_message_ids"], 1)
        self.assertEqual(result["cross_source_message_ids"], 1)
        self.assertEqual(result["exact_cross_source_matches"], 1)

    def test_duplicate_primary_observations(self):
        result = self.report([
            self.event(),
            self.event()
        ])

        self.assertEqual(result["primary_message_ids"], 1)

        self.assertEqual(
            result["messages"][0]["primary_observations"],
            2
        )

    def test_candidate_only_not_primary(self):
        result = self.report([
            self.event(secondary=True)
        ])

        self.assertEqual(result["primary_message_ids"], 0)
        self.assertEqual(result["candidate_only_message_ids"], 1)

    def test_changed_snapshot(self):
        result = self.report([
            self.event(),
            self.event(secondary=True, value="changed")
        ])

        self.assertEqual(result["cross_source_message_ids"], 1)
        self.assertEqual(result["exact_cross_source_matches"], 0)

    def test_distinct_message_ids(self):
        result = self.report([
            self.event(),
            self.event(secondary=True, message_id="456")
        ])

        self.assertEqual(len(result["messages"]), 2)
        self.assertEqual(result["cross_source_message_ids"], 0)

    def test_truncation_prevents_exact_match(self):
        result = self.report([
            self.event(),
            self.event(secondary=True, truncated=True)
        ])

        self.assertEqual(result["exact_cross_source_matches"], 0)

    def test_missing_id_not_grouped(self):
        result = self.report([
            self.event(message_id=None)
        ])

        self.assertEqual(result["ungrouped_observations"], 1)

    def test_synthetic_event_ignored(self):
        event = self.event()
        event["delivery_mode"] = "synthetic"

        result = self.report([event])

        self.assertEqual(result["primary_message_ids"], 0)
        self.assertEqual(result["ignored_observations"], 1)

    def test_foreign_run_ignored(self):
        event = self.event()
        event["run_id"] = "different_run"

        result = self.report([event])

        self.assertEqual(result["ignored_observations"], 1)

    def test_secondary_additional_key(self):
        candidate = self.event(secondary=True)
        candidate["payload"]["extras"]["extra_key"] = "value"

        result = self.report([
            self.event(), candidate
        ])

        self.assertEqual(
            result["messages"][0]["secondary_only_keys"],
            ["extra_key"]
        )


if __name__ == "__main__":
    unittest.main()
