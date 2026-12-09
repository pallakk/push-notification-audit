"""Offline regression coverage for runtime prerequisites."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from auditor.device import AuditError
from auditor.environment import choose_managed_avd, discover_tools, select_managed_port
from auditor.host_readiness import assess_host


class HostReadinessTests(unittest.TestCase):
    def test_apk_api_selects_existing_compatible_managed_environment(self):
        inventory = {
            "managed_avds": [
                {"name": "PushPrivacy-Audit", "api": 30, "abi": "x86_64"},
                {"name": "Research34", "api": 34, "abi": "x86_64"},
            ],
            "devices": [{"online": True, "avd_name": "PushPrivacy-Audit"}],
            "registered_avds": ["PushPrivacy-Audit", "Research34"],
        }
        self.assertEqual(choose_managed_avd(inventory, 33)["name"], "Research34")
        self.assertEqual(choose_managed_avd(inventory, 23)["name"], "PushPrivacy-Audit")
        with self.assertRaisesRegex(AuditError, "No supported"):
            choose_managed_avd(inventory, 35)

    def test_new_compatible_avd_uses_a_distinct_name(self):
        inventory = {
            "managed_avds": [{"name": "PushPrivacy-Audit", "api": 30, "abi": "x86_64"}],
            "registered_avds": ["PushPrivacy-Audit"], "devices": [],
        }
        self.assertEqual(choose_managed_avd(inventory, 34),
                         {"name": "PushPrivacy-Audit-API34", "api": 34})

    def test_observed_incompatible_abi_does_not_create_a_duplicate_avd(self):
        inventory = {
            "managed_avds": [{"name": "PushPrivacy-Audit", "api": 34, "abi": "x86_64"}],
            "registered_avds": ["PushPrivacy-Audit"],
            "devices": [{"online": True, "avd_name": "PushPrivacy-Audit", "abis": ["x86_64"]}],
        }
        with self.assertRaisesRegex(AuditError, "compatible ABI"):
            choose_managed_avd(inventory, 23, native_abis=["arm64-v8a"])
        self.assertEqual(choose_managed_avd(inventory, 23, native_abis=["x86_64"])["name"],
                         "PushPrivacy-Audit")
    def test_port_selection_reuses_running_avd(self):
        inventory = {"diagnostics": [], "devices": [
            {"kind": "emulator", "serial": "emulator-5560", "online": True,
             "avd_name": "Research"},
        ]}
        self.assertEqual(select_managed_port(inventory, "Research"), 5560)
        inventory["devices"].append(dict(inventory["devices"][0], serial="emulator-5562"))
        with self.assertRaisesRegex(AuditError, "Multiple"):
            select_managed_port(inventory, "Research")

    @patch("auditor.environment.port_pair_available", side_effect=[False, True])
    def test_port_selection_skips_busy_pairs(self, available):
        self.assertEqual(select_managed_port({"diagnostics": [], "devices": []}, "Research"), 5554)
        self.assertEqual([call.args[0] for call in available.call_args_list], [5556, 5554])

    def test_explicit_conflicting_adb_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaisesRegex(AuditError, "platform-tools"):
                discover_tools(root / "sdk", root / "other" / "adb.exe")

    def test_adb_and_emulator_share_discovered_sdk(self):
        suffix = ".exe" if os.name == "nt" else ""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sdk = root / "sdk"
            adb = sdk / "platform-tools" / f"adb{suffix}"
            emulator = sdk / "emulator" / f"emulator{suffix}"
            for executable in (adb, emulator):
                executable.parent.mkdir(parents=True)
                executable.touch()
            with (
                patch.dict(os.environ, {"ANDROID_HOME": str(sdk)}),
                patch("auditor.environment.shutil.which", return_value=str(root / "adb")),
            ):
                tools = discover_tools()
            self.assertEqual(Path(tools["adb"]), adb)
            self.assertEqual(Path(tools["emulator"]), emulator)

    def test_reports_pin_mismatch_and_nonzero_acceleration_status(self):
        tools = dict(
            host_os="Windows", host_architecture="AMD64", python_version="3.13.14",
            java=None, node=None, npm=None, adb=None, emulator="fake-emulator",
            sdk_root=None,
        )

        def probe(command):
            output = "accel:\n3\nUnavailable\naccel" if command[-1] == "-accel-check" else ""
            return {"status": "ok", "output": output, "error": ""}

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text("frida==17.24.3\n", encoding="utf-8")
            bundle = root / "frida/build/firebase_agent.bundle.js"
            bundle.parent.mkdir(parents=True)
            bundle.write_text("generated fixture", encoding="utf-8")
            with (
                patch("auditor.host_readiness.discover_tools", return_value=tools),
                patch("auditor.host_readiness.probe", side_effect=probe),
                patch("auditor.host_readiness.version", return_value="17.24.2"),
            ):
                checks = assess_host(root=root, check_acceleration=True)
        self.assertEqual(checks["python_dependencies"]["status"], "incompatible")
        self.assertEqual(checks["acceleration"]["status"], "incompatible")
        self.assertEqual(checks["emulator"]["status"], "unverified")
        self.assertEqual(checks["firebase_bundle"]["status"], "present")
        self.assertEqual(checks["synthetic_bundle"]["status"], "missing")
