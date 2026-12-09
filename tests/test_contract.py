import unittest

from auditor.contract import (
    SCHEMA_VERSION,
    build_evidence_plan,
    validate_marker_fields,
    valid_marker,
)


class EvidenceContractTests(unittest.TestCase):


    def test_default_evidence_contract(self):
        plan = build_evidence_plan()

        self.assertEqual(plan["schema_version"], SCHEMA_VERSION)
        self.assertEqual(plan["delivery_mode"], "live")
        self.assertEqual(
            set(plan["planted_values"]), {"message_body"}
        )

        body = plan["planted_values"]["message_body"]

        self.assertEqual(plan["marker"], body["value"])
        self.assertEqual(plan["planted_value"], body["value"])
        self.assertEqual(body["placement_status"], "planned")
        self.assertEqual(plan["trigger"]["status"], "pending")
        self.assertIsNone(plan["trigger"]["message_id"])

    def test_multiple_fields(self):
        plan = build_evidence_plan(
            fields={
                "message_body": "content",
                "sender": "metadata",
                "channel_name": "metadata"
            }
        )

        values = plan["planted_values"]

        self.assertEqual(len(values), 3)
        self.assertEqual(
            len({v["value"] for v in values.values()}),
            3
        )

        self.assertTrue(valid_marker(
            values["message_body"]["value"], "content"
        ))

        self.assertTrue(valid_marker(
            values["sender"]["value"], "metadata"
        ))

    def test_historical_markers_remain_valid(self):

        self.assertTrue(valid_marker(
            "FCM_AUDIT_BODY_1234567890ABCDEF", "content"
        ))

        self.assertFalse(valid_marker(
            "FCM_AUDIT_META_1234567890ABCDEF", "content"
        ))

        self.assertFalse(valid_marker(
            "an ordinary unrelated message", "content"
        ))

    def test_markers_unique_across_runs(self):
        markers = {
            build_evidence_plan()["marker"]
            for _ in range(100)
        }

        self.assertEqual(len(markers), 100)


    def test_synthetic_provenance(self):
        plan = build_evidence_plan("synthetic")

        self.assertEqual(plan["delivery_mode"], "synthetic")
        self.assertEqual(plan["trigger"]["status"], "pending")

    def test_invalid_delivery_mode(self):
        with self.assertRaises(ValueError):
            build_evidence_plan("unknown")

    def test_invalid_marker_fields(self):
        invalid = [
            {},
            [],
            {"sender": "metadata"},
            {"message_body": "metadata"},
            {"message_body": "content", "sender": "unknown"},
            {"message_body": "content", "invalid field": "metadata"},
            {"message_body": "content", "sender": None}
        ]

        for fields in invalid:
            with self.subTest(fields=fields):
                with self.assertRaises(ValueError):
                    validate_marker_fields(fields)

    def test_configuration_not_modified(self):
        fields = {
            "message_body": "content",
            "sender": "metadata"
        }

        build_evidence_plan(fields=fields)

        self.assertEqual(fields["sender"], "metadata")


if __name__ == "__main__":
    unittest.main()
