import base64
import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import send

from auditor.contract import build_evidence_plan


class SenderIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)

        self.run = build_evidence_plan(fields={
            "message_body": "content",
            "sender": "metadata"
        })

        self.run.update({
            "run_id": "mock_sender_run",
            "package": "com.sfgg.pushtest",
            "status": "observing",
            "observation_started_at": "2026-12-06T19:00:00Z"
        })

        (self.path / "run.json").write_text(
            json.dumps(self.run), encoding="utf-8"
        )

        self.body = self.run["planted_values"]["message_body"]["value"]
        self.sender = self.run["planted_values"]["sender"]["value"]

        # Temporary encryption key used only by these tests.
        self.key = AESGCM.generate_key(bit_length=256)
        self.key_path = self.path / "test.key"
        self.key_path.write_text(
            base64.b64encode(self.key).decode(),
            encoding="utf-8"
        )

        self.message_id = "projects/mock/messages/123"

        mocks = {
            "credentials.Certificate": None,
            "firebase_admin.initialize_app": None,
            "messaging.send": self.message_id,
            "log_send": None
        }

        for name, value in mocks.items():
            patcher = patch.object(
                send, name, return_value=value
            ) if "." not in name else patch(
                "send." + name, return_value=value
            )

            mock = patcher.start()
            self.addCleanup(patcher.stop)

            if name == "messaging.send":
                self.mock_send = mock

        key_patcher = patch.object(
            send, "SHARED_KEY_FILE", str(self.key_path)
        )

        key_patcher.start()
        self.addCleanup(key_patcher.stop)

    def invoke(self, mode, extra=None):
        args = [
            "send.py",
            "--token", "MOCK_TEST_TOKEN",
            "--mode", mode,
            "--audit-run", str(self.path)
        ] + (extra or [])

        with patch("sys.argv", args):
            with redirect_stdout(io.StringIO()):
                with redirect_stderr(io.StringIO()):
                    send.main()

    def receipt(self):
        return json.loads(
            (self.path / "trigger.json").read_text(
                encoding="utf-8"
            )
        )

    def sent_message(self):
        return self.mock_send.call_args.args[0]

    def test_leaky_payload(self):
        self.invoke("leaky")

        msg = self.sent_message()

        self.assertEqual(msg.data["text"], self.body)
        self.assertEqual(msg.data["sender"], self.sender)

        self.assertEqual(msg.notification.body, self.body)
        self.assertEqual(msg.notification.title, self.sender)

        self.assertEqual(
            self.receipt()["message_id"],
            self.message_id
        )

    def test_encrypted_payload(self):
        self.invoke("encrypted")

        msg = self.sent_message()

        self.assertIsNone(msg.notification)
        self.assertEqual(msg.data["sender"], self.sender)
        self.assertNotIn("text", msg.data)
        self.assertNotIn(self.body, json.dumps(msg.data))

        plaintext = AESGCM(self.key).decrypt(
            base64.b64decode(msg.data["nonce"]),
            base64.b64decode(msg.data["ciphertext"]),
            None
        ).decode()

        self.assertEqual(plaintext, self.body)

        self.assertEqual(
            self.receipt()["placements"]["message_body"]["representation"],
            "encrypted"
        )

    def test_sync_payload(self):
        self.invoke("sync")

        msg = self.sent_message()

        self.assertEqual(set(msg.data), {"msg_id"})
        self.assertIsNone(msg.notification)

        self.assertNotIn(self.body, json.dumps(msg.data))
        self.assertNotIn(self.sender, json.dumps(msg.data))

        self.assertTrue(all(
            v["representation"] == "omitted"
            for v in self.receipt()["placements"].values()
        ))

    def test_failed_send_has_no_acceptance_receipt(self):
        self.mock_send.side_effect = RuntimeError(
            "Simulated Firebase failure"
        )

        with self.assertRaises(RuntimeError):
            self.invoke("leaky")

        self.assertTrue(
            (self.path / "trigger_attempt.json").exists()
        )

        self.assertFalse(
            (self.path / "trigger.json").exists()
        )

    def test_duplicate_send_prevented(self):
        self.invoke("leaky")

        with self.assertRaises(ValueError):
            self.invoke("leaky")

        self.assertEqual(self.mock_send.call_count, 1)

    def test_audit_dry_run_rejected(self):
        with self.assertRaises(SystemExit):
            self.invoke("leaky", ["--dry-run"])

        self.mock_send.assert_not_called()

        self.assertFalse(
            (self.path / "trigger.json").exists()
        )

    def test_missing_encryption_key_rejected(self):
        self.key_path.unlink()

        with self.assertRaises(SystemExit):
            self.invoke("encrypted")

        self.mock_send.assert_not_called()
        self.assertFalse(self.key_path.exists())

    def test_no_receipt_before_firebase_acceptance(self):

        def inspect_before_acceptance(*args, **kwargs):
            self.assertTrue(
                (self.path / "trigger_attempt.json").exists()
            )

            self.assertFalse(
                (self.path / "trigger.json").exists()
            )

            return self.message_id

        self.mock_send.side_effect = inspect_before_acceptance

        self.invoke("leaky")

        self.assertEqual(
            self.receipt()["status"], "accepted"
        )


if __name__ == "__main__":
    unittest.main()
