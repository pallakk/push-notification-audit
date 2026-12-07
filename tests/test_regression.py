import copy
import unittest

from auditor.regression import compare_reports


class RegressionTests(unittest.TestCase):

    def setUp(self):

        self.before = {
            "run_id": "baseline",
            "package": "com.sfgg.pushtest",
            "delivery_mode": "synthetic",
            "synthetic_variant": "plaintext",
            "apk_set_sha256": "test_hash",
            "measurement_quality": "complete_within_scope",
            "problems": [],
            "field_findings": {
                "message_body": {
                    "category": "content",
                    "synthetic_input_field": "text",
                    "expected_representation": "plaintext",
                    "finding": "potential_exposure",
                    "notification_hits": [
                        {"field": "text", "form": "plain"}
                    ]
                },
                "sender": {
                    "category": "metadata",
                    "synthetic_input_field": "sender",
                    "expected_representation": "plaintext",
                    "finding": "potential_exposure",
                    "notification_hits": [
                        {"field": "title", "form": "plain"}
                    ]
                }
            }
        }

        self.after = copy.deepcopy(self.before)
        self.after["run_id"] = "candidate"

    def compare(self, mode="regression"):
        return compare_reports(
            self.before, self.after, mode
        )

    def test_unchanged_flows(self):
        result = self.compare()

        self.assertFalse(result["regression_detected"])
        self.assertEqual(len(result["unchanged_flows"]), 2)

    def test_new_sensitive_flow(self):
        self.after["field_findings"]["sender"][
            "notification_hits"
        ].append({
            "field": "text",
            "form": "plain"
        })

        result = self.compare()

        self.assertTrue(result["regression_detected"])
        self.assertEqual(
            len(result["newly_observed_flows"]), 1
        )

    def test_differential_input(self):
        self.after["synthetic_variant"] = "minimal"

        body = self.after["field_findings"]["message_body"]

        body["expected_representation"] = "omitted"
        body["finding"] = "omitted_by_design"
        body["notification_hits"] = []

        result = self.compare("differential")

        self.assertIsNone(result["regression_detected"])
        self.assertEqual(
            len(result["not_reobserved_flows"]), 1
        )

    def test_reject_inconclusive_evidence(self):
        self.after["measurement_quality"] = "inconclusive"

        with self.assertRaises(ValueError):
            self.compare()

    def test_reject_live_evidence(self):
        self.after["delivery_mode"] = "live"

        with self.assertRaises(ValueError):
            self.compare()

    def test_reject_different_regression_inputs(self):
        self.after["synthetic_variant"] = "minimal"

        with self.assertRaises(ValueError):
            self.compare()

    def test_reject_different_differential_apk(self):
        self.after["synthetic_variant"] = "minimal"
        self.after["apk_set_sha256"] = "different"

        with self.assertRaises(ValueError):
            self.compare("differential")

    def test_cross_build_regression_comparison(self):
        self.after["apk_set_sha256"] = "new_build"

        result = self.compare()

        self.assertFalse(result["same_apk_set"])
        self.assertFalse(result["regression_detected"])

    def test_reject_same_run(self):
        self.after["run_id"] = self.before["run_id"]

        with self.assertRaises(ValueError):
            self.compare()


if __name__ == "__main__":
    unittest.main()
