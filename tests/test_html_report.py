
import unittest

from auditor.html_report import html_report
from auditor.contract import build_evidence_plan


class HtmlReportTests(unittest.TestCase):

    def test_static_only(self):
        result = html_report({
            "experiments": [],
            "static_analysis": [{
                "package": "org.example.app",
                "candidate_count": 1,
                "candidate_keys": ["message"]
            }]
        })

        self.assertIn("Static-only audit", result)
        self.assertIn("message", result)
        self.assertIn("org.example.app", result)

    def test_html_escaping(self):
        result = html_report({
            "static_analysis": [{
                "package": "<script>alert(1)</script>",
                "candidate_keys": ["<img src=x>"]
            }]
        })

        self.assertNotIn("<script>", result)
        self.assertNotIn("<img src=x>", result)
        self.assertIn("&lt;script&gt;", result)

    def test_validated_markers_and_private_values(self):
        plan = build_evidence_plan()
        plan.update({
            "run_id": "test-run",
            "package": "org.example.app",
            "private_token": "PRIVATE_SECRET_TOKEN"
        })

        run = {
            "run_id": "test-run",
            "package": "org.example.app",
            "label": "Confirmed exposure",
            "field_findings": {
                "message_body": {
                    "finding": "confirmed_exposure",
                    "payload_locations": [
                        {"field": "message", "form": "plain"}
                    ],
                    "notification_locations": [
                        {"field": "text", "form": "plain"}
                    ]
                }
            }
        }

        result = html_report(
            {"experiments": [run]}, plan
        )

        self.assertIn(plan["marker"], result)
        self.assertIn("Confirmed exposure", result)
        self.assertIn("Matched notification content", result)
        self.assertNotIn("PRIVATE_SECRET_TOKEN", result)

        plan["run_id"] = "unrelated-run"

        result = html_report(
            {"experiments": [run]}, plan
        )

        self.assertNotIn(plan["marker"], result)
