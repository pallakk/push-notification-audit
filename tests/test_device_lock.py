"""Tests for exclusive experiment ownership."""

import tempfile
import unittest
from pathlib import Path

from auditor.device import AuditError
from auditor.device_lock import device_run_lock


class DeviceLockTests(unittest.TestCase):

    A = "20261206T120000Z_aaaaaaaaaa"
    B = "20261206T120000Z_bbbbbbbbbb"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def lock(self, run_id, serial="emulator-5556", **kwargs):
        return device_run_lock(
            serial, run_id, root=self.root, **kwargs
        )

    def test_exclusive_ownership(self):

        with self.lock(self.A):

            with self.assertRaises(AuditError):
                with self.lock(self.B):
                    self.fail("Concurrent lock acquired")

            self.assertEqual(
                (self.root / "emulator-5556.lock")
                .read_text().strip(),
                self.A
            )

        self.assertFalse(
            (self.root / "emulator-5556.lock").exists()
        )

    def test_independent_emulators(self):

        with self.lock(self.A):
            with self.lock(self.B, "emulator-5558"):
                self.assertEqual(
                    len(list(self.root.glob("*.lock"))), 2
                )

    def test_nested_runner_ownership(self):

        with self.lock(self.A):

            with self.lock(self.A, already_held=True):
                pass

            self.assertTrue(
                (self.root / "emulator-5556.lock").exists()
            )

    def test_incorrect_nested_owner(self):

        with self.lock(self.A):
            with self.assertRaises(AuditError):
                with self.lock(self.B, already_held=True):
                    pass

    def test_missing_parent_lock(self):

        with self.assertRaises(AuditError):
            with self.lock(self.A, already_held=True):
                pass

    def test_exception_releases_lock(self):

        with self.assertRaises(RuntimeError):
            with self.lock(self.A):
                raise RuntimeError("Simulated failure")

        with self.lock(self.B):
            pass

    def test_invalid_identifiers(self):

        with self.assertRaises(AuditError):
            with self.lock("../invalid"):
                pass

        with self.assertRaises(AuditError):
            with self.lock(self.A, "../invalid"):
                pass


if __name__ == "__main__":
    unittest.main()
