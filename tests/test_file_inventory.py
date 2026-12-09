"""Artifact inventory availability and path privacy."""

import tempfile
import unittest
from pathlib import Path

from auditor.file_inventory import inspection_command, inventory
from auditor.html_report import evidence_files_section
from auditor.report import generate


class FileInventoryTests(unittest.TestCase):
    def test_live_files_distinguish_missing_evidence_and_optional_inspector(self):
        with tempfile.TemporaryDirectory() as temp:
            run_id = "20261209T110000Z_aaaaaaaaaa"
            root = Path(temp)
            run = root / "runs" / run_id
            run.mkdir(parents=True)
            (run / "run.json").touch()
            (run / "fcm.jsonl").touch()
            files = inventory(root / "report", mode="live", run_dir=run, run_id=run_id)
            by_name = {item["filename"]: item for item in files}
            self.assertEqual(by_name["fcm.jsonl"]["status"], "Available")
            self.assertEqual(by_name["fcm.jsonl"]["privacy"], "Private evidence")
            self.assertEqual(by_name["notifications.jsonl"]["status"], "Unavailable")
            self.assertEqual(by_name["developer_report.html"]["status"], "Optional · not generated")
            self.assertNotIn("synthetic_events.jsonl", by_name)
            html = evidence_files_section(files, inspection_command(run, run_id),
                                          current_report="dynamic_report.html")
            self.assertIn(f"runs/{run_id}/fcm.jsonl", html)
            self.assertIn(f'<a href="./../runs/{run_id}/fcm.jsonl"><code>runs/{run_id}/fcm.jsonl</code></a>', html)
            self.assertNotIn('href="./developer_report.html"', html)
            self.assertNotIn('href="./../runs/' + run_id + '/notifications.jsonl"', html)
            self.assertIn("Local private evidence", html)
            self.assertNotIn("<th>Privacy</th>", html)
            self.assertNotIn("<td>Private evidence</td>", html)
            self.assertIn("fcm_payload", html)
            self.assertIn("--private", html)
            self.assertNotIn(temp, html)

    def test_static_has_no_runtime_artifact_expectations(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            (out / "static.json").touch()
            files = inventory(out, mode="static")
            self.assertEqual([(item["filename"], item["status"]) for item in files],
                             [("static.json", "Available"),
                              ("static_report.html", "Available")])

    def test_report_marks_inspector_available_only_when_generated(self):
        fixture = Path(__file__).parent / "fixtures/generated/fixture_third_party_confirmed"
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "report"
            generate([fixture], [], out, private=True)
            html = (out / "dynamic_report.html").read_text(encoding="utf-8")
            self.assertIn("Evidence &amp; Output Files", html)
            self.assertIn("developer_report.html", html)
            self.assertNotIn("Optional · not generated", html)
            self.assertNotIn(str(fixture.resolve()), html)
