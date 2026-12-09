import json
import unittest

from auditor.compare import compare_keys
from auditor.metadata_findings import verify_metadata


class MetadataTests(unittest.TestCase):

    def setUp(self):
        self.run = {
            "run_id": "test_run",
            "package": "com.discord"
        }

        self.validation = {
            **self.run,
            "verification_method":
                "researcher_supplied_expected_values",
            "expected_values_private": {
                "user_id": "TEST_PRIVATE_ID",
                "user_username": "TEST_DISPLAY"
            },
            "field_results": {
                "user_id": "exact_match"
            },
            "field_semantics": {
                "user_username": "sender_display_name"
            }
        }

        self.snapshots = [{
            "user_id": "TEST_PRIVATE_ID",
            "user_username": "TEST_DISPLAY"
        }]

    def verify(self):
        return verify_metadata(
            self.run, self.snapshots, self.validation
        )


    def test_verified_metadata_report(self):
        result = self.verify()

        self.assertEqual(result["exact_matches"], 2)

        self.assertEqual(
            result["verified_field_semantics"],
            {"user_username": "sender_display_name"}
        )

        self.assertEqual(
            result["field_results"]["channel_id"],
            "not_tested"
        )

        output = json.dumps(result)

        self.assertNotIn("TEST_PRIVATE_ID", output)
        self.assertNotIn("TEST_DISPLAY", output)

    def test_recomputes_claimed_results(self):
        self.snapshots[0]["user_id"] = "different"
        self.assertEqual(
            self.verify()["field_results"]["user_id"],
            "mismatch"
        )


    def test_missing_field(self):
        del self.snapshots[0]["user_id"]
        self.assertEqual(
            self.verify()["field_results"]["user_id"],
            "not_observed"
        )

    def test_conflicting_values(self):
        self.snapshots.append({"user_id": "different"})
        self.assertEqual(
            self.verify()["field_results"]["user_id"],
            "conflicting_observations"
        )

    def test_missing_value_in_second_snapshot(self):
        self.snapshots.append({})
        self.assertNotIn(
            "user_id",
            self.verify()["verified_metadata_fields"]
        )


    def test_invalid_metadata_evidence_rejected(self):
        cases = {
            "foreign run":
                lambda t: t.validation.update(run_id="another_run"),

            "empty snapshots":
                lambda t: t.snapshots.clear(),

            "unknown method":
                lambda t: t.validation.update(
                    verification_method="unknown"
                )
        }

        for case, mutate in cases.items():
            with self.subTest(case=case):
                self.setUp()
                mutate(self)

                with self.assertRaises(ValueError):
                    self.verify()


class CompareTests(unittest.TestCase):

    def test_reserved_keys(self):
        result = compare_keys(
            {"message", "sender"},
            {"message", "from", "google.message_id"}
        )

        self.assertEqual(
            result["non_reserved_dynamic_key_count"], 1
        )
        self.assertEqual(result["overlap_count"], 1)

    def test_overlap(self):
        result = compare_keys(
            {"message", "sender", "title", "__sound", "google.message_id"},
            {"message", "sender", "__sound", "google.message_id"}
        )

        self.assertEqual(result["overlap_count"], 2)
        self.assertEqual(result["static_only_keys"], ["title"])
        self.assertEqual(result["dynamic_only_keys"], [])
        self.assertEqual(result["reserved_dynamic_keys"], ["__sound", "google.message_id"])
        self.assertEqual(result["reserved_static_keys"], result["reserved_dynamic_keys"])
        self.assertEqual(result["observed_key_recall_percent"], 100)

    def test_empty_dynamic(self):
        result = compare_keys({"message"}, set())
        self.assertIsNone(
            result["observed_key_recall_percent"]
        )

    def test_duplicate_keys(self):
        result = compare_keys(
            ["message", "message"],
            ["message", "message"]
        )

        self.assertEqual(result["overlap_count"], 1)


if __name__ == "__main__":
    unittest.main()
