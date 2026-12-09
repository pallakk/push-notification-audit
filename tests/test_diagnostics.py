import json
import re
import unittest
from pathlib import Path

from auditor.diagnostics import (
    CATALOG, PROBLEM_CODES, code_for, diagnose, measurement_checks,
)
from matcher import match_run, read_tagged

REPO = Path(__file__).resolve().parent.parent
REPORTING = Path(__file__).parent / "fixtures" / "reporting_v2"
EVALUATORS = [
    "auditor/third_party.py", "auditor/findings.py",
    "auditor/synthetic_findings.py", "auditor/correlation.py", "matcher.py",
    "auditor/generalized.py", "auditor/live_scope.py",
]


def load(name):
    folder = REPORTING / name
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    result = match_run(folder)
    fcm = read_tagged(folder / "fcm.jsonl")
    notes = read_tagged(folder / "notifications.jsonl")
    return run, result, fcm, notes


class CatalogTests(unittest.TestCase):

    def test_every_mapped_code_is_in_catalog(self):
        for code in set(PROBLEM_CODES.values()):
            self.assertIn(code, CATALOG)

    def test_every_evaluator_problem_string_is_classified(self):
        pattern = re.compile(
            r'(?:problems\.append|raise ValueError|inconclusive_report)\(\s*'
            r'(?:run_dir,\s*(?:run|\{\}),\s*)?"([^"]+)"')
        unclassified = set()
        for name in EVALUATORS:
            text = (REPO / name).read_text(encoding="utf-8")
            for match in pattern.finditer(text):
                if code_for(match.group(1)) == "UNCLASSIFIED_PROBLEM":
                    unclassified.add(match.group(1))
        self.assertEqual(unclassified, set())

    def test_unknown_problem_falls_back(self):
        self.assertEqual(code_for("something new"), "UNCLASSIFIED_PROBLEM")


class DiagnoseTests(unittest.TestCase):

    def codes(self, name):
        run, result, fcm, notes = load(name)
        return [d["code"] for d in diagnose(run, result, fcm, notes)["diagnostics"]]

    def test_clean_run_has_no_diagnostics(self):
        self.assertEqual(self.codes("F01_discord_background"), [])

    def test_instrumentation_failure(self):
        codes = self.codes("F09_instrumentation_failure")
        self.assertIn("SDK_HOOK_NOT_ATTACHED", codes)
        self.assertIn("COLLECTION_ERRORS", codes)

    def test_idle_run_is_no_delivery_not_interruption(self):
        codes = self.codes("F03_discord_idle")
        self.assertIn("NO_DELIVERY_OBSERVED", codes)
        self.assertNotIn("EXPERIMENT_INTERRUPTED", codes)

    def test_candidate_only(self):
        self.assertIn("CANDIDATE_ONLY", self.codes("F10_secondary_candidate_only"))

    def test_positive_finding_problems_are_limiting_not_blocking(self):
        run, result, fcm, notes = load("F11_partial_coverage_positive")
        diags = diagnose(run, result, fcm, notes)["diagnostics"]
        self.assertTrue(diags)
        self.assertEqual({d["severity"] for d in diags}, {"limiting"})

    def test_raw_errors_only_in_private_details(self):
        run, result, fcm, notes = load("F09_instrumentation_failure")
        out = diagnose(run, result, fcm, notes)

        public = json.dumps(out["diagnostics"])
        private = json.dumps(out["private_details"])
        for error in run["errors"]:
            self.assertNotIn(error, public)
            self.assertIn(error, private)

    def test_every_entry_has_explanation_and_next_steps(self):
        run, result, fcm, notes = load("F09_instrumentation_failure")
        for entry in diagnose(run, result, fcm, notes)["diagnostics"]:
            for key in ("title", "explanation", "effect_on_interpretation",
                        "next_steps", "component", "phase"):
                self.assertTrue(entry[key], (entry["code"], key))


class MeasurementCheckTests(unittest.TestCase):

    def checks(self, name, static=None):
        run, result, fcm, notes = load(name)
        return {c["check"]: c["status"]
                for c in measurement_checks(run, result, fcm, notes, static)}

    def test_complete_run_checks(self):
        checks = self.checks("F01_discord_background")
        for name in ("marker_matched", "instrumentation_initialized",
                     "listener_initialized", "app_state_verified",
                     "observation_completed", "metadata_verified",
                     "coverage_complete", "notification_timing"):
            self.assertEqual(checks[name], "passed", name)

    def test_failures_are_not_reported_as_passed(self):
        checks = self.checks("F09_instrumentation_failure")
        self.assertEqual(checks["instrumentation_initialized"], "failed")
        self.assertEqual(checks["observation_completed"], "failed")
        self.assertEqual(checks["marker_matched"], "failed")

    def test_missing_information_is_not_recorded(self):
        checks = self.checks("F05_controlled_encrypted")
        self.assertEqual(checks["apk_identity"], "not_recorded")

    def test_apk_mismatch_against_static(self):
        checks = self.checks("F01_discord_background", static={"apk_sha256": "f" * 64})
        self.assertEqual(checks["apk_identity"], "failed")

    def test_apk_match_against_static(self):
        static = json.loads((REPORTING / "F01_discord_background" / "static.json")
                            .read_text(encoding="utf-8"))
        self.assertEqual(self.checks("F01_discord_background", static)["apk_identity"],
                         "passed")


if __name__ == "__main__":
    unittest.main()
