"""Exercise failed audit stages and their local research artifacts."""

import io
import json
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from auditor import audit, report
from auditor.device import AuditError
from auditor.onboarding import OnboardingBlocked, OnboardingCancelled, onboard


FIXTURE = Path(__file__).parent / "fixtures/reporting_v2/F01_discord_background/static.json"


class AuditAttemptTests(unittest.TestCase):
    def exercise(self, stage, failure, root):
        apk = root / "generated.apk"
        apk.touch()
        static = json.loads(FIXTURE.read_text(encoding="utf-8"))
        static["app_name"] = "Example Chat"
        args = SimpleNamespace(apk=apk, package=None, mode="live", config=None,
                               name="PushPrivacy-Audit", device="emulator-5556",
                               adb=None, ready=False, state="background",
                               observe_seconds=5, maestro=None,
                               experiment_type="messaging", trigger_type="manual")
        phone = Mock()
        phone.shell.side_effect = lambda command, **_: (
            "34" if command.endswith("version.sdk") else
            "x86_64" if command.endswith("abilist") else ""
        )
        phone.text.return_value = "Success"
        def interrupt_after_capture(args, *, run_id, lock_held):
            run = root / "runs" / run_id
            run.mkdir(parents=True)
            (run / "run.json").write_text(
                '{"observation_started_at":"2026-12-09T10:00:00Z"}', encoding="utf-8"
            )
            (run / "fcm.jsonl").write_text('{"event":"fcm_payload"}\n', encoding="utf-8")
            raise KeyboardInterrupt

        collector = interrupt_after_capture if stage == "observation" else failure if stage == "instrumentation" else None
        with (
            patch.object(audit, "ROOT", root),
            patch.object(audit.os, "chdir"),
            patch.object(audit, "device_run_lock", return_value=nullcontext()),
            patch.object(audit, "analyze", return_value=static),
            patch.object(audit, "Device", return_value=phone),
            patch.object(audit, "inspect_apk"),
            patch.object(audit, "check_compatibility"),
            patch.object(audit, "require_device", side_effect=failure if stage == "environment" else None),
            patch.object(audit, "fingerprint_installed_apks",
                         return_value={"base_apk_sha256": static["apk_sha256"], "apk_set_sha256": "test-set"}),
            patch.object(audit, "onboard", side_effect=failure if stage == "onboarding" else None),
            patch.object(audit, "execute", side_effect=collector),
            redirect_stdout(io.StringIO()),
        ):
            if stage == "installation":
                phone.text.side_effect = failure
            status = audit.audit(args)
        output = next((root / "results/unified").iterdir())
        return status, output

    def test_staged_failures_preserve_static_and_do_not_invent_evidence(self):
        for stage, error, expected, code in (
            ("environment", AuditError("emulator unavailable"), "device_unavailable", 2),
            ("installation", AuditError("install refused"), "apk_installation_failed", 2),
            ("onboarding", OnboardingBlocked("registration blocked"), "onboarding_blocked", 2),
            ("onboarding", OnboardingCancelled("cancelled"), "cancelled", 130),
            ("instrumentation", AuditError("hook failed"), "instrumentation_failed", 2),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                status, output = self.exercise(stage, error, root)
                attempt = json.loads((output / "attempt.json").read_text(encoding="utf-8"))
                self.assertEqual((status, attempt["stage"], attempt["status"]), (code, stage, expected))
                self.assertEqual(attempt["dynamic_evaluation"], "not_evaluated")
                self.assertTrue(attempt["base_apk_sha256"])
                self.assertTrue((output / "static.json").is_file())
                dynamic = (output / "dynamic_report.html").read_text(encoding="utf-8")
                self.assertIn("Dynamic attempt report", dynamic)
                self.assertIn("<h1>Example Chat notification privacy audit</h1>", dynamic)
                self.assertIn(f"<code>{attempt['package']}</code>", dynamic)
                self.assertIn(f"<span>Version {attempt['app_version']}</span>", dynamic)
                self.assertIn("Static APK analysis", (output / "static_report.html").read_text(encoding="utf-8"))
                self.assertFalse((root / "runs").exists())

    def test_attempt_only_campaign_includes_app_without_counting_as_measured(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, output = self.exercise("onboarding", OnboardingBlocked("private reason"), root)
            campaign = root / "campaign.json"
            campaign.write_text(json.dumps({"experiments": [
                {"attempt_path": str(output / "attempt.json")},
            ]}), encoding="utf-8")
            data = report.generate_campaign(campaign, root / "reports")
            self.assertEqual(data["aggregates"]["apps_attempted"], 1)
            self.assertEqual(data["aggregates"]["apps_successfully_measured"], 0)
            self.assertEqual(data["aggregates"]["runs"], 0)
            self.assertEqual(data["experiments"][0]["verdict"], "Not evaluated")
            self.assertNotIn("private reason", json.dumps(data))
            self.assertNotIn("private reason", (output / "dynamic_report.html").read_text(encoding="utf-8"))

    def test_onboarding_can_record_a_block(self):
        with patch("builtins.input", side_effect=["b", "registration unavailable"]):
            with self.assertRaisesRegex(OnboardingBlocked, "registration unavailable"):
                onboard(Mock(), "com.example.audit")

    def test_interrupted_observation_keeps_original_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            code, output = self.exercise("observation", None, root)
            attempt = json.loads((output / "attempt.json").read_text(encoding="utf-8"))
            self.assertEqual(code, 130)
            self.assertEqual((attempt["stage"], attempt["status"]), ("observation", "observation_interrupted"))
            evidence = root / "runs" / attempt["run_id"] / "fcm.jsonl"
            self.assertEqual(evidence.read_text(encoding="utf-8"), '{"event":"fcm_payload"}\n')
            self.assertIn("fcm.jsonl", (output / "dynamic_report.html").read_text(encoding="utf-8"))

    def test_preparation_reuses_static_report_on_compatibility_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apk = root / "generated.apk"
            apk.write_bytes(b"generated")
            static = json.loads(FIXTURE.read_text(encoding="utf-8"))
            static["apk_sha256"] = audit.digest(apk)
            args = SimpleNamespace(apk=apk, package=None, mode="live", config=None,
                                   name="PushPrivacy-Audit", device="emulator-5556",
                                   adb=None, prepare_only=True)
            with (
                patch.object(audit, "ROOT", root), patch.object(audit.os, "chdir"),
                patch.object(audit, "analyze", return_value=static) as analyze,
                patch.object(audit, "inspect_apk", return_value=("com.discord", 36, "36", set())),
                patch.object(audit, "Device") as device,
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(audit.audit(args), 0)
                output = next((root / "results/unified").iterdir())
                args.prepare_only = False
                args.resume_attempt = output.name
                args.preparation_failed = "APK requires Android API 36"
                args.preparation_stage = "compatibility"
                self.assertEqual(audit.audit(args), 2)
                self.assertEqual(len(list((root / "results/unified").iterdir())), 1)
                analyze.assert_called_once()
                device.assert_not_called()
            attempt = json.loads((output / "attempt.json").read_text(encoding="utf-8"))
            self.assertEqual(attempt["status"], "apk_incompatible")
            self.assertEqual(attempt["apk_requirements"]["min_api"], 36)
            self.assertIn("Static APK analysis", (output / "static_report.html").read_text(encoding="utf-8"))
