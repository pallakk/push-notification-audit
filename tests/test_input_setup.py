"""Binding reusable private inputs to a new audit preserves entry claims."""

import json
import tempfile
import unittest
from pathlib import Path

from auditor.experiment_inputs import InputsError
from auditor.input_setup import prepare_inputs


class InputSetupTests(unittest.TestCase):
    def test_metadata_only_config_keeps_the_default_marker_workflow_available(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "metadata.json"
            path.write_text(json.dumps({
                "inputs_schema_version": 1, "sensitive_fields": {},
                "expected_metadata": {"recipient": {"value": "synthetic-recipient"}},
            }), encoding="utf-8")
            data = prepare_inputs(path, False, "com.example.app", "run-2")
            self.assertFalse(data["sensitive_fields"])
            self.assertEqual(data["expected_metadata"]["recipient"]["value"], "synthetic-recipient")

    def test_reusable_config_keeps_private_fields_and_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "inputs.json"
            path.write_text(json.dumps({
                "inputs_schema_version": 1,
                "sensitive_fields": {"title": {
                    "value": "Fictional appointment", "category": "health",
                    "match_policy": "exact_text", "entry_status": "confirmed_entered",
                }},
                "expected_metadata": {"account": {
                    "value": "fictional-account", "semantic_category": "personal_identity",
                }},
            }), encoding="utf-8")
            data = prepare_inputs(path, False, "com.example.calendar", "run-1")
            self.assertEqual(data["run_id"], "run-1")
            self.assertEqual(data["package"], "com.example.calendar")
            self.assertFalse(data["sensitive_fields"]["title"]["shareable"])
            self.assertEqual(data["sensitive_fields"]["title"]["entry_status"], "confirmed_entered")
            self.assertEqual(data["expected_metadata"]["account"]["value"], "fictional-account")
            data["package"] = "com.example.other"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(InputsError, "selected app"):
                prepare_inputs(path, False, "com.example.calendar", "run-1")
