import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import matcher
import test_findings


class MatcherIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.root = Path(self.tmp.name)
        self.path = self.root / "test_run"
        self.path.mkdir()

        # Reuse the validated controlled experiment fixture.
        self.fixture = test_findings.FindingsTests()
        self.fixture.setUp()

    def write_json(self, name, data):
        (self.path / name).write_text(
            json.dumps(data), encoding="utf-8"
        )

    def write_jsonl(self, name, rows):
        (self.path / name).write_text(
            "".join(json.dumps(row) + chr(10) for row in rows),
            encoding="utf-8"
        )

    def save(self):
        f = self.fixture

        self.write_json("run.json", f.run)
        self.write_json("trigger.json", f.receipt)
        self.write_jsonl("fcm.jsonl", f.fcm)
        self.write_jsonl(
            "notifications.jsonl", f.notifications
        )

    def report(self):
        self.save()
        return matcher.match_run(self.path)

    def test_complete_cli_workflow(self):
        self.save()

        out = self.root / "reports"
        script = Path(matcher.__file__).resolve()

        result = subprocess.run(
            [
                sys.executable,
                str(script),
                str(self.path),
                "--out", str(out)
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        self.assertEqual(
            result.returncode, 0, result.stderr
        )

        self.assertIn(
            "Confirmed exposure", result.stdout
        )

        report_path = (
            out / "com.sfgg.pushtest" / "matches"
            / "test_findings.json"
        )

        report = json.loads(
            report_path.read_text(encoding="utf-8")
        )

        self.assertEqual(
            set(report["confirmed_fields"]),
            {"message_body", "sender"}
        )

    def test_unknown_schema(self):
        self.fixture.run["schema_version"] = 999
        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_malformed_run_json(self):
        self.save()

        (self.path / "run.json").write_text(
            "invalid JSON", encoding="utf-8"
        )

        result = matcher.match_run(self.path)

        self.assertEqual(
            result["label"], "Inconclusive"
        )


    def test_reject_live_evidence_as_synthetic(self):
        self.fixture.run["delivery_mode"] = "synthetic"

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_reject_controlled_evidence_as_discord(self):
        self.fixture.run["package"] = "com.discord"

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_valid_discord_workflow(self):
        from test_third_party import ThirdPartyTests

        fixture = ThirdPartyTests()
        fixture.setUp()

        fixture.payload["payload"]["extras"]["user_id"] = (
            "TEST_PRIVATE_SENDER"
        )

        self.write_json("run.json", fixture.run)
        self.write_jsonl("fcm.jsonl", fixture.fcm)

        self.write_jsonl(
            "notifications.jsonl", fixture.notifications
        )

        self.write_json("metadata_validation.json", {
            "run_id": fixture.run["run_id"],
            "package": fixture.run["package"],
            "verification_method":
                "researcher_supplied_expected_values",
            "expected_values_private": {
                "user_id": "TEST_PRIVATE_SENDER"
            }
        })

        report = matcher.match_run(self.path)

        self.assertEqual(report["label"], "Confirmed exposure")
        self.assertEqual(
            report["measurement_quality"], "complete_within_scope"
        )
        self.assertEqual(
            report["metadata_validation"]["verified_metadata_fields"],
            ["user_id"]
        )

        self.assertNotIn(
            "TEST_PRIVATE_SENDER", json.dumps(report)
        )

    def test_valid_synthetic_workflow(self):
        from test_synthetic_findings import SyntheticTests

        fixture = SyntheticTests()
        fixture.setUp()

        message_id = "synthetic-" + "a" * 32

        fixture.run["synthetic_message_id"] = message_id
        fixture.receipt["extras"]["google.message_id"] = message_id

        self.write_json("run.json", fixture.run)
        self.write_json("injection.json", fixture.receipt)

        self.write_jsonl(
            "synthetic_events.jsonl", fixture.events
        )

        self.write_jsonl(
            "notifications.jsonl", fixture.notes
        )

        report = matcher.match_run(self.path)

        self.assertEqual(report["label"], "Potential exposure")
        self.assertEqual(report["delivery_mode"], "synthetic")
        self.assertEqual(report["confirmed_fields"], [])
        self.assertEqual(report["fcm_payloads"], 0)

        self.assertEqual(
            report["potential_exposure_fields"],
            ["message_body", "sender"]
        )


    def test_missing_provenance(self):
        self.fixture.payload.pop("delivery_mode")

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_unknown_instrumentation_source(self):
        self.fixture.payload[
            "instrumentation_source"
        ] = "unknown"

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )

    def test_notification_only_not_classified_as_safe(self):
        self.fixture.fcm.remove(
            self.fixture.payload
        )

        self.assertEqual(
            self.report()["label"], "Inconclusive"
        )


if __name__ == "__main__":
    unittest.main()
