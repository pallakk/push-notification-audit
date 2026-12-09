import json
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from auditor.experiment_inputs import InputsError, load_inputs, validate_inputs
from auditor.field_classifier import classify_fields, load_annotations
from auditor.generalized import evaluate_generalized
from auditor.metadata_check import correlated_snapshots
from auditor.metadata_findings import verify_metadata
from auditor.metadata_verify import discord_expected_metadata, verify_expected_metadata
from auditor.provenance import EVIDENCE_KEY
from auditor.typed_match import is_distinctive, match_value, parse_date
from matcher import match_run, read_tagged

GENERATED = Path(__file__).parent / "fixtures" / "generated"
REPORTING = Path(__file__).parent / "fixtures" / "reporting_v2"
CALENDAR = GENERATED / "fixture_calendar_generalized"
WEAK = GENERATED / "fixture_weak_match_only"


def spec(value, policy, **extra):
    return {"value": value, "match_policy": policy, "category": "health", **extra}


class TypedMatchTests(unittest.TestCase):

    def test_distinctive_vs_low_entropy(self):
        self.assertTrue(is_distinctive("Appointment with Dr. Pancakes"))
        self.assertTrue(is_distinctive(
            "The purple penguin stole my pancakes. [AUDIT-BODY-0123456789ABCDEF]"))
        self.assertFalse(is_distinctive("John"))
        self.assertFalse(is_distinctive("75"))

    def test_exact_text_strength(self):
        hits = match_value(spec("Appointment with Dr. Pancakes", "exact_text"),
                           {"t": "Re: Appointment with Dr. Pancakes"})
        self.assertEqual(hits[0]["strength"], "strong")
        self.assertEqual(match_value(spec("John", "exact_text"), {"n": "John"})[0]["strength"],
                         "weak")

    def test_no_fuzzy_matching(self):
        self.assertEqual(match_value(spec("Appointment with Dr. Pancakes", "exact_text"),
                                     {"t": "Appointment with Dr Pancakes"}), [])

    def test_normalization_only_when_requested(self):
        observed = {"t": "APPOINTMENT   with dr. pancakes"}
        self.assertEqual(match_value(spec("Appointment with Dr. Pancakes", "exact_text"),
                                     observed), [])
        hits = match_value(spec("Appointment with Dr. Pancakes", "normalized_text"), observed)
        self.assertEqual(hits[0]["match_type"], "normalized_text")

    def test_base64_is_encoding_not_encryption(self):
        import base64
        value = "Appointment with Dr. Pancakes"
        hits = match_value(spec(value, "exact_text"),
                           {"b": base64.b64encode(value.encode()).decode()})
        self.assertEqual(hits[0]["match_type"], "encoded_base64")
        self.assertIn("not encryption", hits[0]["note"])
        self.assertNotIn("encrypt", hits[0]["match_type"])

    def test_random_looking_string_is_not_assumed_encrypted(self):
        hits = match_value(spec("Appointment with Dr. Pancakes", "exact_text"),
                           {"blob": "q8Zr0xLw2PaS9hYb1kT"})
        self.assertEqual(hits, [])

    def test_typed_dates(self):
        s = spec("2027-01-17", "typed_date")
        values = {"a": "2027-01-17", "b": "2027-01-17T09:30:00-05:00",
                  "c": 1800180000, "d": "2027-01-18", "e": True}
        hits = {tuple(h["field_path"]): h for h in match_value(s, values)}
        self.assertEqual(set(hits), {("a",), ("b",), ("c",)})
        self.assertTrue(all(h["strength"] == "weak" for h in hits.values()))
        self.assertIn("UTC", hits[("c",)]["note"])
        self.assertEqual(parse_date("not a date"), (None, None))

    def test_typed_numbers(self):
        s = spec(75, "typed_numeric")
        hits = match_value(s, {"a": "75", "b": 75.0, "c": "750", "d": False, "e": [75]})
        self.assertEqual(sorted(tuple(h["field_path"]) for h in hits), [("a",), ("b",), ("e", 0)])

    def test_structured_subset(self):
        s = spec({"city": "Ann Arbor", "zip": "48104"}, "structured")
        hits = match_value(s, {"loc": json.dumps({"city": "Ann Arbor", "zip": "48104", "x": 1})})
        self.assertEqual(hits[0]["field_path"], ["loc"])
        self.assertEqual(hits[0]["strength"], "strong")


class InputsValidationTests(unittest.TestCase):

    def setUp(self):
        self.run = json.loads((CALENDAR / "run.json").read_text(encoding="utf-8"))
        self.data = json.loads((CALENDAR / "experiment_inputs.json").read_text(encoding="utf-8"))

    def test_valid_inputs(self):
        clean = validate_inputs(self.data, self.run)
        self.assertEqual(len(clean["sensitive_fields"]), 6)

    def test_rejects_foreign_run(self):
        self.data["run_id"] = "other"
        with self.assertRaises(InputsError):
            validate_inputs(self.data, self.run)

    def test_rejects_unknown_policy_and_category(self):
        for key, value in (("match_policy", "fuzzy"), ("category", "gossip")):
            data = deepcopy(self.data)
            data["sensitive_fields"]["appointment_title"][key] = value
            with self.subTest(key=key), self.assertRaises(InputsError):
                validate_inputs(data, self.run)

    def test_rejects_bad_field_path(self):
        self.data["sensitive_fields"]["appointment_title"]["expected_field_path"] = "a.b"
        with self.assertRaises(InputsError):
            validate_inputs(self.data, self.run)

    def test_yaml_inputs(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "experiment_inputs.yaml"
            path.write_text(yaml.safe_dump(self.data), encoding="utf-8")
            self.assertEqual(len(load_inputs(path, self.run)["sensitive_fields"]), 6)

    def test_invalid_inputs_make_run_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            shutil.copytree(CALENDAR, run_dir)
            (run_dir / "experiment_inputs.json").write_text("{broken", encoding="utf-8")
            result = match_run(run_dir)
        self.assertEqual(result["label"], "Inconclusive")
        self.assertIn("Invalid experiment inputs", result["problems"])


class GeneralizedEvaluationTests(unittest.TestCase):

    def test_calendar_fixture(self):
        r = match_run(CALENDAR)
        f = r["field_findings"]

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "complete_within_scope")
        self.assertEqual(f["appointment_title"]["correlation_basis"], ["distinctive_value"])
        self.assertEqual(f["appointment_date"]["correlation_basis"],
                         ["co_located_with_distinctive_value"])
        self.assertEqual(f["reminder_minutes"]["correlation_basis"],
                         ["researcher_field_mapping"])
        self.assertEqual(f["appointment_note"]["payload_hits"][0]["form"], "encoded_base64")
        self.assertEqual(f["patient_weight"]["finding"], "undetermined")
        self.assertNotIn("message_body", f)

    def test_calendar_metadata_verified(self):
        meta = match_run(CALENDAR)["metadata_validation"]
        self.assertEqual(meta["verification_levels"],
                         {"calendar_account": "independently_verified"})

    def test_weak_only_stays_candidate(self):
        r = match_run(WEAK)
        self.assertEqual(r["label"], "Inconclusive")
        self.assertEqual(r["candidate_fields"], ["appointment_date", "patient_weight"])
        self.assertEqual(r["confirmed_fields"], [])
        self.assertIn("Weak match without independent corroboration", r["problems"])

    def test_result_inputs_summary_has_no_values(self):
        r = match_run(CALENDAR)
        text = json.dumps(r["experiment_inputs"])
        self.assertNotIn("Pancakes", text)
        self.assertNotIn("fixture-calendar-0001", text)

    def test_planted_marker_still_analyzed_with_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "F01"
            shutil.copytree(REPORTING / "F01_discord_background", run_dir)
            run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            (run_dir / "experiment_inputs.json").write_text(json.dumps({
                "inputs_schema_version": 1, "run_id": run["run_id"],
                "package": run["package"],
                "sensitive_fields": {"sender_name": {
                    "value": "Captain Pancakes", "category": "personal_identity",
                    "match_policy": "exact_text"}},
            }), encoding="utf-8")
            r = match_run(run_dir)

        self.assertIn("message_body", r["confirmed_fields"])
        # Short name is weak but co-located with the distinctive marker.
        self.assertEqual(r["field_findings"]["sender_name"]["correlation_basis"],
                         ["co_located_with_distinctive_value"])
        # Discord expected values are carried into the general verifier.
        self.assertEqual(r["metadata_validation"]["exact_matches"], 5)

    def test_collection_problems_shared_with_marker_evaluator(self):
        run = json.loads((CALENDAR / "run.json").read_text(encoding="utf-8"))
        inputs = load_inputs(CALENDAR / "experiment_inputs.json", run)
        fcm = [e for e in read_tagged(CALENDAR / "fcm.jsonl") if e.get("event") != "hook_ready"]
        notes = read_tagged(CALENDAR / "notifications.jsonl")

        r = evaluate_generalized(run, fcm, notes, inputs)

        self.assertEqual(r["label"], "Confirmed exposure")
        self.assertEqual(r["measurement_quality"], "partial")
        self.assertIn("SDK hook readiness missing", r["problems"])

    def test_strong_value_in_notification_outside_window(self):
        run = json.loads((CALENDAR / "run.json").read_text(encoding="utf-8"))
        inputs = load_inputs(CALENDAR / "experiment_inputs.json", run)
        fcm = read_tagged(CALENDAR / "fcm.jsonl")
        notes = read_tagged(CALENDAR / "notifications.jsonl")
        notes[1]["timestamp"] = "2025-12-31T00:00:00+00:00"

        r = evaluate_generalized(run, fcm, notes, inputs)

        self.assertIn("Marker notification outside observation window", r["problems"])
        excluded = r["field_findings"]["appointment_title"]["excluded_evidence_refs"]
        self.assertEqual(excluded[0]["within_observation_window"], False)


class MetadataVerifyTests(unittest.TestCase):

    def discord(self):
        folder = REPORTING / "F01_discord_background"
        run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
        fcm = read_tagged(folder / "fcm.jsonl")
        validation = json.loads((folder / "metadata_validation.json").read_text(encoding="utf-8"))
        return run, fcm, validation

    def test_discord_regression_matches_existing_verifier(self):
        run, fcm, validation = self.discord()
        snapshots = correlated_snapshots(run, fcm)

        old = verify_metadata(run, snapshots, validation)["field_results"]
        new = verify_expected_metadata(
            discord_expected_metadata(validation),
            [{"payload": {"extras": s}} for s in snapshots])["field_results"]

        self.assertEqual(old, new)
        self.assertEqual(sum(v == "exact_match" for v in new.values()), 5)

    def test_discord_mismatch_regression(self):
        run, fcm, validation = self.discord()
        validation["expected_values_private"]["user_id"] = "999"
        snapshots = correlated_snapshots(run, fcm)

        old = verify_metadata(run, snapshots, validation)["field_results"]
        new = verify_expected_metadata(
            discord_expected_metadata(validation),
            [{"payload": {"extras": s}} for s in snapshots])["field_results"]
        self.assertEqual(old["user_id"], "mismatch")
        self.assertEqual(old, new)

    def test_substring_is_not_a_match(self):
        events = [{"payload": {"extras": {"user_id": "100000000000000001"}}}]
        result = verify_expected_metadata(
            {"acct": {"value": "1000", "semantic_category": "personal_identity",
                      "expected_field_path": None}}, events)
        self.assertEqual(result["field_results"]["acct"], "not_observed")

    def test_no_correlated_payload(self):
        result = verify_expected_metadata(
            {"acct": {"value": "x", "semantic_category": "unknown",
                      "expected_field_path": None}}, [])
        self.assertEqual(result["status"], "not_evaluated")

    def test_conflicting_observations(self):
        events = [{"payload": {"extras": {"id": "A"}}}, {"payload": {"extras": {"id": "B"}}}]
        result = verify_expected_metadata(
            {"acct": {"value": "A", "semantic_category": "unknown",
                      "expected_field_path": ["id"]}}, events)
        self.assertEqual(result["field_results"]["acct"], "conflicting_observations")


class FieldClassifierTests(unittest.TestCase):

    def rows(self, annotations=None):
        folder = REPORTING / "F01_discord_background"
        result = match_run(folder)
        fcm = read_tagged(folder / "fcm.jsonl")
        rows = classify_fields(result, fcm, result["metadata_validation"], annotations)
        return {".".join(map(str, r["field_path"])): r for r in rows}

    def test_statuses(self):
        rows = self.rows()
        self.assertEqual(rows["message_content"]["evidence_status"], "verified_experimental_match")
        self.assertEqual(rows["user_id"]["evidence_status"], "independently_verified")
        self.assertEqual(rows["google.message_id"]["evidence_status"], "infrastructure")
        self.assertEqual(rows["__sound"]["evidence_status"], "infrastructure")
        self.assertEqual(rows["user_avatar"]["evidence_status"], "heuristic_candidate")

    def test_heuristic_never_becomes_verified(self):
        rows = self.rows()
        for key, row in rows.items():
            if row["evidence_status"] in ("verified_experimental_match", "independently_verified"):
                self.assertIn(key, {"message", "message_content", "user_username", "user_id",
                                    "receiving_user_id", "channel_id", "message_id"})

    def test_value_types_as_captured(self):
        rows = self.rows()
        # Captured as strings; Android types are not inferred.
        self.assertEqual(rows["channel_type"]["value_types"], ["string"])

    def test_annotations_applied_without_touching_evidence(self):
        folder = REPORTING / "F01_discord_background"
        before = (folder / "fcm.jsonl").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "annotations.json"
            path.write_text(json.dumps({"annotations_schema_version": 1, "fields": {
                "notif_type_id": {"meaning": "Notification category",
                                  "category": "other", "note": "Seen in app UI"}}}),
                            encoding="utf-8")
            rows = self.rows(load_annotations(path))
        self.assertEqual(rows["notif_type_id"]["evidence_status"], "researcher_annotated")
        self.assertEqual(rows["notif_type_id"]["suggested_meaning"], "Notification category")
        self.assertEqual((folder / "fcm.jsonl").read_bytes(), before)

    def test_unknown_field_is_unclassified(self):
        result = {"field_findings": {}}
        fcm = [{"event": "fcm_payload", "payload": {"extras": {"x_internal_7": "1"}},
                EVIDENCE_KEY: {}}]
        rows = classify_fields(result, fcm)
        self.assertEqual(rows[0]["evidence_status"], "unclassified")


if __name__ == "__main__":
    unittest.main()
