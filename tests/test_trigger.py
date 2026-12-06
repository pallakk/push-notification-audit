import json
import tempfile
import unittest
from pathlib import Path

from auditor.contract import build_evidence_plan
from auditor.trigger import (
    prepare_controlled_trigger,
    reserve_trigger,
    record_acceptance,
)


class TriggerTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)

        self.run = build_evidence_plan(fields={
            "message_body": "content",
            "sender": "metadata"
        })

        self.run.update({
            "run_id": "test_run",
            "package": "com.sfgg.pushtest",
            "status": "observing",
            "observation_started_at": "2026-12-06T19:00:00Z"
        })

        self.save()

    def save(self):
        (self.path / "run.json").write_text(
            json.dumps(self.run), encoding="utf-8"
        )

    def test_leaky_placements(self):
        plan = prepare_controlled_trigger(self.path, "leaky")

        self.assertEqual(
            plan["placements"]["message_body"]["representation"],
            "plaintext"
        )
        self.assertEqual(
            plan["placements"]["sender"]["representation"],
            "plaintext"
        )

    def test_encrypted_placements(self):
        plan = prepare_controlled_trigger(self.path, "encrypted")

        self.assertEqual(
            plan["placements"]["message_body"]["representation"],
            "encrypted"
        )
        self.assertEqual(
            plan["placements"]["sender"]["representation"],
            "plaintext"
        )

    def test_sync_placements(self):
        plan = prepare_controlled_trigger(self.path, "sync")

        self.assertTrue(all(
            field["representation"] == "omitted"
            for field in plan["placements"].values()
        ))

    def test_no_acceptance_before_send(self):
        plan = prepare_controlled_trigger(self.path, "leaky")

        reserve_trigger(self.path, plan)

        self.assertFalse(
            (self.path / "trigger.json").exists()
        )

    def test_acceptance_receipt(self):
        plan = prepare_controlled_trigger(self.path, "leaky")
        reserve_trigger(self.path, plan)

        message_id = "projects/test/messages/123"

        receipt = record_acceptance(
            self.path, plan, message_id
        )

        self.assertEqual(receipt["status"], "accepted")
        self.assertEqual(receipt["message_id"], message_id)
        self.assertEqual(
            receipt["delivery_mode"], "live"
        )

        saved = json.loads(
            (self.path / "trigger.json").read_text()
        )

        self.assertEqual(saved, receipt)

    def test_repeated_send_rejected(self):
        plan = prepare_controlled_trigger(self.path, "leaky")
        reserve_trigger(self.path, plan)

        with self.assertRaises(ValueError):
            prepare_controlled_trigger(self.path, "leaky")

    def test_inactive_run_rejected(self):
        self.run["status"] = "initializing"
        self.save()

        with self.assertRaises(ValueError):
            prepare_controlled_trigger(self.path, "leaky")

    def test_synthetic_run_rejected(self):
        self.run["delivery_mode"] = "synthetic"
        self.save()

        with self.assertRaises(ValueError):
            prepare_controlled_trigger(self.path, "leaky")

    def test_third_party_package_rejected(self):
        self.run["package"] = "com.discord"
        self.save()

        with self.assertRaises(ValueError):
            prepare_controlled_trigger(self.path, "leaky")

    def test_missing_message_id_rejected(self):
        plan = prepare_controlled_trigger(self.path, "leaky")
        reserve_trigger(self.path, plan)

        with self.assertRaises(ValueError):
            record_acceptance(self.path, plan, "")

        self.assertFalse(
            (self.path / "trigger.json").exists()
        )


if __name__ == "__main__":
    unittest.main()
