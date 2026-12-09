
import unittest

from auditor.html_report import html_report
from auditor.contract import build_evidence_plan


class HtmlReportTests(unittest.TestCase):

    def test_static_only(self):
        result = html_report({
            "experiments": [],
            "static_analysis": [{
                "app_name": "Example App",
                "package": "org.example.app",
                "app_homepage": "https://example.org/",
                "apk_source": "https://example.org/download?platform=android&version=1",
                "candidate_count": 1,
                "candidate_keys": ["message"],
                "key_locations": {"message": [{"raw": "ExampleHandler onMessage"}]},
            }]
        })

        self.assertIn("<h1>Example App notification privacy audit</h1>", result)
        self.assertIn("Static report", result)
        self.assertIn('href="https://example.org/"', result)
        self.assertIn('href="https://example.org/download?platform=android&amp;version=1"', result)
        self.assertIn("Network calls in handler code", result)
        self.assertIn("Possible decryption code", result)
        self.assertIn("ExampleHandler onMessage", result)
        self.assertNotIn("View code evidence", result)
        self.assertIn("APK identity (SHA-256)", result)
        self.assertIn("identifies the exact base APK file used for analysis", result)
        self.assertIn("message", result)
        self.assertIn("org.example.app", result)
        for removed in ("RESEARCH PREVIEW", "Evidence-based notification privacy findings",
                        "Static-only audit", "Scope and limitations", "<footer>"):
            self.assertNotIn(removed, result)

    def test_html_escaping(self):
        result = html_report({
            "static_analysis": [{
                "package": "<script>alert(1)</script>",
                "app_homepage": "javascript:alert(1)",
                "apk_source": "file:///private/build.apk",
                "candidate_keys": ["<img src=x>"]
            }]
        })

        self.assertNotIn("<script>", result)
        self.assertNotIn("<img src=x>", result)
        self.assertIn("&lt;script&gt;", result)
        self.assertNotIn("javascript:", result)
        self.assertNotIn("private/build.apk", result)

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
