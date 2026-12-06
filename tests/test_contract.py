import unittest

from auditor.contract import (
    SCHEMA_VERSION,
    build_evidence_plan,
    validate_marker_fields,
)


class EvidenceContractTests(unittest.TestCase):

    def test_default_plan(self):
        plan = build_evidence_plan()

        self.assertEqual(plan["schema_version"], SCHEMA_VERSION)
        self.assertEqual(plan["delivery_mode"], "live")
        self.assertEqual(
            set(plan["planted_values"]),
            {"message_body"}
        )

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

        self.assertTrue(
            values["message_body"]["value"].startswith(
                "FCM_AUDIT_BODY_"
            )
        )

        self.assertTrue(
            values["sender"]["value"].startswith(
                "FCM_AUDIT_META_"
            )
        )

    def test_markers_unique_across_runs(self):
        markers = {
            build_evidence_plan()["marker"]
            for _ in range(100)
        }

        self.assertEqual(len(markers), 100)

    def test_legacy_marker_aliases(self):
        plan = build_evidence_plan()

        primary = plan["planted_values"]["message_body"]["value"]

        self.assertEqual(plan["marker"], primary)
        self.assertEqual(plan["planted_value"], primary)

    def test_trigger_initially_unconfirmed(self):
        plan = build_evidence_plan()

        self.assertEqual(plan["trigger"]["status"], "pending")
        self.assertIsNone(plan["trigger"]["message_id"])

        for field in plan["planted_values"].values():
            self.assertEqual(field["placement_status"], "planned")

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
