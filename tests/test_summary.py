import json
import tempfile
import unittest
from pathlib import Path

import test_third_party
import test_synthetic_findings

from auditor.summary import (
    build_summary,
    markdown_report,
    summarize_static
)


class SummaryTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.path = Path(self.tmp.name)

    def write_json(self, name, value):
        (self.path / name).write_text(
            json.dumps(value), encoding="utf-8"
        )

    def write_events(self, name, rows):
        (self.path / name).write_text(
            "".join(
                json.dumps(row) + chr(10)
                for row in rows
            ),
            encoding="utf-8"
        )

    def test_live_summary_and_private_value_redaction(self):

        f = test_third_party.ThirdPartyTests()
        f.setUp()

        private_id = "PRIVATE_TEST_ACCOUNT_ID"

        f.payload["payload"]["extras"]["user_id"] = private_id

        self.write_json("run.json", f.run)
        self.write_events("fcm.jsonl", f.fcm)
        self.write_events(
            "notifications.jsonl", f.notifications
        )

        self.write_json("metadata_validation.json", {
            "run_id": f.run["run_id"],
            "package": f.run["package"],
            "verification_method":
                "researcher_supplied_expected_values",
            "expected_values_private": {
                "user_id": private_id
            }
        })

        summary = build_summary([self.path], [])
        run = summary["experiments"][0]

        self.assertEqual(run["label"], "Confirmed exposure")
        self.assertEqual(
            run["verified_metadata_fields"], ["user_id"]
        )

        for output in (
            json.dumps(summary),
            markdown_report(summary)
        ):
            self.assertNotIn(private_id, output)
            self.assertNotIn(f.marker, output)

    def test_synthetic_summary_preserves_provenance(self):

        f = test_synthetic_findings.SyntheticTests()
        f.setUp()

        self.write_json("run.json", f.run)
        self.write_json("injection.json", f.receipt)
        self.write_events("synthetic_events.jsonl", f.events)
        self.write_events("notifications.jsonl", f.notes)

        summary = build_summary([self.path], [])
        run = summary["experiments"][0]

        self.assertEqual(run["label"], "Potential exposure")
        self.assertEqual(run["delivery_mode"], "synthetic")
        self.assertEqual(run["confirmed_fields"], [])
        self.assertEqual(run["fcm_payloads"], 0)

        self.assertIn(
            "Potential exposure",
            markdown_report(summary)
        )

    def test_static_analysis_matches_exact_apk(self):

        self.write_json("static.json", {
            "app": "com.discord",
            "version": "test",
            "apk_sha256": "matching_hash",
            "handler_classes": [],
            "keys": [{"key": "message"}],
            "uses_decryption": False,
            "network_call_in_handler": False
        })

        experiments = [
            {
                "run_id": "matching",
                "package": "com.discord",
                "base_apk_sha256": "matching_hash"
            },
            {
                "run_id": "different",
                "package": "com.discord",
                "base_apk_sha256": "different_hash"
            }
        ]

        result = summarize_static(
            self.path / "static.json", experiments
        )

        self.assertEqual(
            result["matching_experiment_ids"], ["matching"]
        )

    def test_reject_comparisons_outside_selected_matrix(self):

        with self.assertRaises(ValueError):
            build_summary(
                [self.path], [],
                static_live=self.path / "unselected"
            )


if __name__ == "__main__":
    unittest.main()
