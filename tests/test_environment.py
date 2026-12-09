"""Offline tests for research-environment discovery."""

import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from auditor.environment import (
    probe,
    parse_adb_devices,
    parse_avd_names,
    parse_avd_identity,
    discover_tools,
    discover_managed_avds,
    discover_environment
)


class EnvironmentDiscoveryTests(unittest.TestCase):

    def test_no_connected_devices(self):
        self.assertEqual(
            parse_adb_devices("List of devices attached\n"),
            []
        )

    def test_multiple_devices(self):

        devices = parse_adb_devices(
            "List of devices attached\n"
            "emulator-5554\tdevice\n"
            "emulator-5556\toffline\n"
            "TEST_PHONE\tunauthorized\n"
        )

        self.assertEqual(len(devices), 3)
        self.assertTrue(devices[0]["online"])
        self.assertFalse(devices[1]["online"])
        self.assertEqual(
            devices[2]["kind"], "external"
        )
        self.assertFalse(devices[2]["online"])

    def test_ignore_adb_startup_messages(self):

        result = parse_adb_devices(
            "* daemon not running; starting now\n"
            "* daemon started successfully\n"
            "List of devices attached\n"
            "emulator-5556\tdevice\n"
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["serial"], "emulator-5556"
        )

    def test_invalid_device_lines(self):

        result = parse_adb_devices(
            "List of devices attached\n"
            "garbage\n"
            "something invalid\n"
            "bad;serial device\n"
        )

        self.assertEqual(result, [])

    def test_no_permissions(self):

        result = parse_adb_devices(
            "TEST_PHONE no permissions\n"
        )

        self.assertEqual(
            result[0]["state"], "no_permissions"
        )

    def test_registered_avd_names(self):

        result = parse_avd_names(
            "PushPrivacy-Audit\n"
            "Medium_Phone_API_37.0\n"
            "FCM-Research\n"
            "PushPrivacy-Audit\n"
            "Unexpected diagnostic message\n"
        )

        self.assertEqual(
            result,
            [
                "FCM-Research",
                "Medium_Phone_API_37.0",
                "PushPrivacy-Audit"
            ]
        )

    def test_identity_normalization(self):

        for output in (
            "PushPrivacy-Audit\nOK\n",
            "PushPrivacy-Audit\r\nOK\r\n",
            "PushPrivacy-Audit\r\r\nOK\r\n",
            "  PushPrivacy-Audit  \n OK "
        ):

            with self.subTest(output=output):

                self.assertEqual(
                    parse_avd_identity(output),
                    "PushPrivacy-Audit"
                )

    def test_reject_ambiguous_identity(self):

        for output in (
            "",
            "OK",
            "PushPrivacy-Audit",
            "PushPrivacy-Audit\nOther-AVD\nOK",
            "KO: unknown command",
            "PushPrivacy-Audit\nERROR"
        ):

            with self.subTest(output=output):

                self.assertIsNone(
                    parse_avd_identity(output)
                )

    @patch("auditor.environment.subprocess.run")
    def test_probe_success(self, run):

        run.return_value = subprocess.CompletedProcess(
            args=["adb", "devices"],
            returncode=0,
            stdout="List of devices attached\n",
            stderr=""
        )

        result = probe(["adb", "devices"])

        self.assertEqual(result["status"], "ok")
        self.assertEqual(
            result["output"],
            "List of devices attached"
        )

        self.assertEqual(
            run.call_args.kwargs["timeout"], 10
        )

    @patch("auditor.environment.subprocess.run")
    def test_probe_timeout(self, run):

        run.side_effect = subprocess.TimeoutExpired(
            cmd=["adb", "devices"],
            timeout=3
        )

        result = probe(
            ["adb", "devices"], timeout=3
        )

        self.assertEqual(result["status"], "timeout")

    @patch("auditor.environment.subprocess.run")
    def test_probe_missing_executable(self, run):

        run.side_effect = FileNotFoundError()

        result = probe(["missing-executable"])

        self.assertEqual(
            result["status"], "unavailable"
        )

    @patch("auditor.environment.subprocess.run")
    def test_probe_nonzero_exit(self, run):

        run.return_value = subprocess.CompletedProcess(
            args=["adb", "devices"],
            returncode=1,
            stdout="",
            stderr="Generated ADB failure"
        )

        result = probe(["adb", "devices"])

        self.assertEqual(result["status"], "failed")

    def test_explicit_missing_sdk(self):

        with tempfile.TemporaryDirectory() as temp:

            root = Path(temp) / "missing-sdk"

            tools = discover_tools(
                sdk_root=str(root)
            )

            self.assertIsNone(tools["adb"])
            self.assertIsNone(tools["emulator"])

    def test_managed_manifest_discovery(self):

        with tempfile.TemporaryDirectory() as temp:

            root = Path(temp)

            folder = (
                root / "tools" / "avds"
                / "PushPrivacy-Audit.avd"
            )

            folder.mkdir(parents=True)

            (folder / "audit-environment.json").write_text(
                json.dumps({
                    "avd_name": "PushPrivacy-Audit",
                    "android_api": 34,
                    "abi": "x86_64"
                }),
                encoding="utf-8"
            )

            result = discover_managed_avds(root)

            self.assertEqual(len(result), 1)

            self.assertEqual(
                result[0]["name"], "PushPrivacy-Audit"
            )

    def test_reject_mismatched_managed_manifest(self):

        with tempfile.TemporaryDirectory() as temp:

            root = Path(temp)

            folder = (
                root / "tools" / "avds"
                / "Unexpected.avd"
            )

            folder.mkdir(parents=True)

            (folder / "audit-environment.json").write_text(
                json.dumps({
                    "avd_name": "PushPrivacy-Audit"
                }),
                encoding="utf-8"
            )

            self.assertEqual(
                discover_managed_avds(root), []
            )

    @patch("auditor.environment.discover_managed_avds")
    @patch("auditor.environment.discover_tools")
    @patch("auditor.environment.probe")
    def test_fresh_machine(
        self, mock_probe, mock_tools, mock_managed
    ):

        mock_tools.return_value = {
            "adb": None,
            "emulator": None
        }

        mock_managed.return_value = []

        result = discover_environment()

        self.assertEqual(result["devices"], [])
        self.assertEqual(result["registered_avds"], [])

        self.assertIn(
            {
                "component": "adb",
                "status": "missing"
            },
            result["diagnostics"]
        )

        mock_probe.assert_not_called()

    @patch("auditor.environment.discover_managed_avds")
    @patch("auditor.environment.discover_tools")
    @patch("auditor.environment.probe")
    def test_mixed_device_inventory(
        self, mock_probe, mock_tools, mock_managed
    ):

        mock_tools.return_value = {
            "adb": "mock-adb",
            "emulator": "mock-emulator"
        }

        mock_managed.return_value = [
            {"name": "PushPrivacy-Audit"}
        ]

        mock_probe.side_effect = [
            {
                "status": "ok",
                "output": "PushPrivacy-Audit\nExisting-AVD",
                "error": ""
            },
            {
                "status": "ok",
                "output": (
                    "List of devices attached\n"
                    "emulator-5554\tdevice\n"
                    "emulator-5556\tdevice\n"
                    "emulator-5558\toffline\n"
                    "TEST_PHONE\tdevice\n"
                ),
                "error": ""
            },
            {
                "status": "ok",
                "output": "Existing-AVD\nOK",
                "error": ""
            },
            {
                "status": "ok",
                "output": "PushPrivacy-Audit\nOK",
                "error": ""
            }
        ]

        result = discover_environment()

        devices = {
            d["serial"]: d
            for d in result["devices"]
        }

        self.assertEqual(len(devices), 4)

        self.assertFalse(
            devices["emulator-5554"]["managed_name_match"]
        )

        self.assertTrue(
            devices["emulator-5556"]["managed_name_match"]
        )

        self.assertIsNone(
            devices["emulator-5558"]["avd_name"]
        )

        self.assertIsNone(
            devices["TEST_PHONE"]["avd_name"]
        )

        # Only the two online emulators are queried.
        self.assertEqual(mock_probe.call_count, 4)

    @patch("auditor.environment.discover_managed_avds")
    @patch("auditor.environment.discover_tools")
    @patch("auditor.environment.probe")
    def test_unresponsive_emulator_identity(
        self, mock_probe, mock_tools, mock_managed
    ):

        mock_tools.return_value = {
            "adb": "mock-adb",
            "emulator": None
        }

        mock_managed.return_value = []

        mock_probe.side_effect = [
            {
                "status": "ok",
                "output": "emulator-5556\tdevice",
                "error": ""
            },
            {
                "status": "timeout",
                "output": "",
                "error": "Generated timeout"
            }
        ]

        result = discover_environment()

        device = result["devices"][0]

        self.assertEqual(
            device["identity_status"], "timeout"
        )

        self.assertIsNone(device["avd_name"])

        self.assertFalse(
            device["managed_name_match"]
        )


if __name__ == "__main__":
    unittest.main()
