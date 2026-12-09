import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditor.report import generate


ROOT = Path(__file__).parents[1]
RUN = ROOT / "tests/fixtures/reporting_v2/F01_discord_background"
STATIC = RUN / "static.json"


class SeparatedReportTests(unittest.TestCase):
    def test_dynamic_run_emits_the_same_standalone_static_report(self):
        with tempfile.TemporaryDirectory() as temp:
            static_out = Path(temp) / "static-only"
            dynamic_out = Path(temp) / "dynamic"
            generate([], [STATIC], static_out)
            generate([RUN], [STATIC], dynamic_out)
            self.assertEqual(
                (static_out / "static_report.html").read_bytes(),
                (dynamic_out / "static_report.html").read_bytes(),
            )
            self.assertTrue((dynamic_out / "dynamic_report.html").is_file())

    def test_dynamic_report_has_comparison_reference_without_static_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "dynamic"
            generate([RUN], [STATIC], out)
            html = (out / "dynamic_report.html").read_text(encoding="utf-8")
            self.assertIn("Open the separate static report", html)
            self.assertIn("relevant payload fields observed during this experiment", html)
            self.assertNotIn("Candidate payload keys", html)
            self.assertNotIn("Handler classes and APK identity", html)
            self.assertNotIn("<code>dynamic_report.html</code>", html)
            self.assertIn('<a href="./static_report.html"><code>static_report.html</code></a>', html)
            self.assertIn("<th>File / Path</th><th>Purpose</th><th>Status</th>", html)

    def test_static_only_has_no_dynamic_methodology_sections(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "static"
            generate([], [STATIC], out)
            html = (out / "static_report.html").read_text(encoding="utf-8")
            self.assertIn("Static APK analysis", html)
            self.assertIn(
                "This analysis inspects the base APK for Firebase message handlers and "
                "keys that their code may read from incoming push notification payloads.",
                html,
            )
            self.assertNotIn("Findings come from base APK code inspection.", html)
            self.assertIn("These reveal possible network activity.", html)
            self.assertNotIn("Actual destinations and transfers remain unverified.", html)
            self.assertNotIn("<code>static_report.html</code>", html)
            self.assertIn("<th>File / Path</th><th>Purpose</th><th>Status</th>", html)
            self.assertNotIn("What sensitive information was observed", html)
            self.assertFalse((out / "dynamic_report.html").exists())

    def test_named_apk_and_recorded_run_have_matching_headings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "fixture"
            shutil.copytree(RUN, run)
            static_path = run / "static.json"
            static = json.loads(static_path.read_text(encoding="utf-8"))
            static["app_name"] = "Example & Chat"
            static_path.write_text(json.dumps(static), encoding="utf-8")
            metadata_path = run / "run.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["app_name"] = static["app_name"]
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

            paired, offline = root / "paired", root / "offline"
            generate([run], [static_path], paired)
            generate([run], [], offline)
            for path in (paired / "static_report.html", paired / "dynamic_report.html",
                         offline / "dynamic_report.html"):
                html = path.read_text(encoding="utf-8")
                self.assertIn("<h1>Example &amp; Chat notification privacy audit</h1>", html)
                self.assertIn(f"<code>{static['app']}</code>", html)
                self.assertIn(f"<span>Version {static['version']}</span>", html)


if __name__ == "__main__":
    unittest.main()
