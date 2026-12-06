import unittest
from unittest.mock import Mock

from auditor.app_state import (
    top_resumed_package,
    sample_app_state,
    prepare_manual_state,
    summarize_app_state,
)


class AppStateTests(unittest.TestCase):

    def test_api34_top_activity(self):
        output = (
            "  topResumedActivity=ActivityRecord{abc "
            "u0 com.sfgg.pushtest/.MainActivity t1}"
        )

        self.assertEqual(
            top_resumed_package(output),
            "com.sfgg.pushtest"
        )

    def test_older_resumed_activity(self):
        output = (
            "  mResumedActivity: ActivityRecord{abc "
            "u0 com.android.launcher3/.Launcher t2}"
        )

        self.assertEqual(
            top_resumed_package(output),
            "com.android.launcher3"
        )

    def test_unrecognized_activity(self):
        self.assertIsNone(
            top_resumed_package("No resumed activity")
        )

    def test_foreground_sample(self):
        device = Mock()
        device.pid.return_value = 123
        device.shell.return_value = (
            "topResumedActivity=ActivityRecord{abc "
            "u0 com.sfgg.pushtest/.MainActivity t1}"
        )

        sample = sample_app_state(
            device, "com.sfgg.pushtest"
        )

        self.assertEqual(sample["state"], "foreground")

    def test_background_sample(self):
        device = Mock()
        device.pid.return_value = 123
        device.shell.return_value = (
            "topResumedActivity=ActivityRecord{abc "
            "u0 com.android.launcher3/.Launcher t1}"
        )

        sample = sample_app_state(
            device, "com.sfgg.pushtest"
        )

        self.assertEqual(sample["state"], "background")

    def test_missing_pid_is_unknown(self):
        device = Mock()
        device.pid.return_value = None

        sample = sample_app_state(
            device, "com.sfgg.pushtest"
        )

        self.assertEqual(sample["state"], "unknown")

    def test_consistent_samples(self):
        samples = [
            {"state": "background"},
            {"state": "background"}
        ]

        result = summarize_app_state(
            samples, "background", True
        )

        self.assertTrue(result["app_state_verified"])

    def test_state_transition_not_verified(self):
        samples = [
            {"state": "background"},
            {"state": "foreground"}
        ]

        result = summarize_app_state(
            samples, "background", True
        )

        self.assertFalse(result["app_state_verified"])
        self.assertEqual(result["app_state"], "unknown")

    def test_incomplete_run_not_verified(self):
        samples = [
            {"state": "background"},
            {"state": "background"}
        ]

        result = summarize_app_state(
            samples, "background", False
        )

        self.assertFalse(result["app_state_verified"])

    def test_single_sample_not_sufficient(self):
        result = summarize_app_state(
            [{"state": "background"}],
            "background",
            True
        )

        self.assertFalse(result["app_state_verified"])


if __name__ == "__main__":
    unittest.main()
