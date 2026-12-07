import unittest
from unittest.mock import Mock

from auditor.device import AuditError
from auditor.fingerprint import (
    parse_apk_paths,
    parse_sha256,
    artifact_digest,
    fingerprint_installed_apks
)


class FingerprintTests(unittest.TestCase):

    def test_split_paths(self):
        output = chr(10).join([
            "package:/data/app/example/base.apk",
            "package:/data/app/example/split_config.en.apk",
            "package:/data/app/example/split_config.x86_64.apk"
        ])

        self.assertEqual(
            len(parse_apk_paths(output)), 3
        )

    def test_empty_paths_rejected(self):
        with self.assertRaises(AuditError):
            parse_apk_paths("")

    def test_unsafe_path_rejected(self):
        with self.assertRaises(AuditError):
            parse_apk_paths(
                "package:/data/app/example;command/base.apk"
            )

    def test_missing_base_rejected(self):
        with self.assertRaises(AuditError):
            parse_apk_paths(
                "package:/data/app/split_config.en.apk"
            )

    def test_valid_sha256(self):
        digest = "a" * 64

        self.assertEqual(
            parse_sha256(digest + "  base.apk"),
            digest
        )

    def test_invalid_sha256(self):
        with self.assertRaises(AuditError):
            parse_sha256("invalid hash")

    def test_manifest_order_independent(self):
        artifacts = [
            {"name": "base.apk", "sha256": "a" * 64},
            {"name": "split.apk", "sha256": "b" * 64}
        ]

        self.assertEqual(
            artifact_digest(artifacts),
            artifact_digest(list(reversed(artifacts)))
        )

    def test_split_change_changes_fingerprint(self):
        artifacts = [
            {"name": "base.apk", "sha256": "a" * 64},
            {"name": "split.apk", "sha256": "b" * 64}
        ]

        original = artifact_digest(artifacts)

        artifacts[1]["sha256"] = "c" * 64

        self.assertNotEqual(
            original, artifact_digest(artifacts)
        )

    def test_device_fingerprint(self):
        device = Mock()

        paths = chr(10).join([
            "package:/data/app/example/base.apk",
            "package:/data/app/example/split.apk"
        ])

        device.shell.side_effect = [
            paths,
            "a" * 64 + "  base.apk",
            "b" * 64 + "  split.apk",
            paths
        ]

        result = fingerprint_installed_apks(
            device, "com.sfgg.pushtest"
        )

        self.assertEqual(result["apk_count"], 2)
        self.assertEqual(
            result["base_apk_sha256"], "a" * 64
        )

    def test_installation_change_rejected(self):
        device = Mock()

        device.shell.side_effect = [
            "package:/data/app/old/base.apk",
            "a" * 64 + "  base.apk",
            "package:/data/app/new/base.apk"
        ]

        with self.assertRaises(AuditError):
            fingerprint_installed_apks(
                device, "com.sfgg.pushtest"
            )


if __name__ == "__main__":
    unittest.main()
