import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from auditor import run, synthetic_run
from auditor.app_identity import run_app_identity
from auditor.device import AuditError


class AppIdentityTests(unittest.TestCase):
    def test_historical_labels_and_matching_static_fallback(self):
        run_meta = {"package": "org.example.a", "environment": {"base_apk_sha256": "same"}}
        static = {"app": "org.example.a", "apk_sha256": "same", "app_name": "Example", "version": "2"}
        self.assertEqual(run_app_identity(run_meta, static),
                         {"name": "Example", "package": "org.example.a", "version": "2"})
        self.assertEqual(run_app_identity(run_meta, {**static, "apk_sha256": "other"})["name"],
                         "org.example.a")
        self.assertEqual(run_app_identity({**run_meta, "app_name": " Recorded "}, static)["name"],
                         "Recorded")
        self.assertEqual(run_app_identity({**run_meta, "app_name": "@string/app_name"})["name"],
                         "org.example.a")

    def test_collectors_persist_identity_before_observation(self):
        for module, collect, package in (
            (run, run._execute, "org.example.app"),
            (synthetic_run, synthetic_run._collect, synthetic_run.PACKAGE),
        ):
            with self.subTest(module=module.__name__), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                static = root / "static.json"
                static.write_text(json.dumps({
                    "app": package, "app_name": "Example App", "version": "1.0",
                    "apk_sha256": "same", "keys": [],
                }), encoding="utf-8")
                args = SimpleNamespace(config=None, static=static, variant="minimal", device="emulator-5556",
                                       adb=None, server=None, start_server=False, observe_seconds=1)
                device = Mock(serial=args.device)
                device.preflight.return_value = {}
                with (
                    patch.object(module, "ROOT", root),
                    patch.object(module, "Device", return_value=device),
                    patch.object(module, "fingerprint_installed_apks",
                                 return_value={"base_apk_sha256": "same", "apk_count": 1}),
                    patch.object(run, "load_config", return_value={
                        "package": package, "scenario": "test", "delivery_mode": "live",
                        "marker_fields": {}, "observe_seconds": 1, "app_state": "background",
                    }),
                    patch.object(run, "device_epoch", side_effect=AuditError("clock unavailable")),
                    patch("builtins.print"),
                ):
                    collect(args, "identity-test")
                saved = json.loads((root / "runs/identity-test/run.json").read_text(encoding="utf-8"))
                self.assertEqual(saved["app_name"], "Example App")
                self.assertEqual(saved["app_version"], "1.0")
