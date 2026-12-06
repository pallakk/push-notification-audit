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

    def test_exact_matches(self):
        self.assertEqual(self.verify()["exact_matches"], 2)

    def test_recomputes_claimed_results(self):
        self.snapshots[0]["user_id"] = "different"
        self.assertEqual(
            self.verify()["field_results"]["user_id"],
            "mismatch"
        )

    def test_private_values_not_exported(self):
        output = json.dumps(self.verify())
        self.assertNotIn("TEST_PRIVATE_ID", output)
        self.assertNotIn("TEST_DISPLAY", output)

    def test_display_name_semantics(self):
        self.assertEqual(
            self.verify()["verified_field_semantics"],
            {"user_username": "sender_display_name"}
        )

    def test_untested_field(self):
        self.assertEqual(
            self.verify()["field_results"]["channel_id"],
            "not_tested"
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

    def test_foreign_run_rejected(self):
        self.validation["run_id"] = "another_run"
        with self.assertRaises(ValueError):
            self.verify()

    def test_empty_snapshots_rejected(self):
        self.snapshots = []
        with self.assertRaises(ValueError):
            self.verify()

    def test_invalid_method_rejected(self):
        self.validation["verification_method"] = "unknown"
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
            {"message", "sender", "title"},
            {"message", "sender", "__sound"}
        )

        self.assertEqual(result["overlap_count"], 2)
        self.assertEqual(result["static_only_keys"], ["title"])
        self.assertEqual(result["dynamic_only_keys"], ["__sound"])
        self.assertEqual(result["observed_key_recall_percent"], 66.67)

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
