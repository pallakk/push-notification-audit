"""Offline regression tests for generated reporting fixtures."""

import json
import unittest
from pathlib import Path

from matcher import match_run
from auditor.summary import build_summary
from auditor.html_report import html_report


ROOT = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "reporting_v2"
)


REQUIRED = {
    "F01_discord_background",
    "F02_discord_foreground",
    "F03_discord_idle",
    "F04_controlled_plaintext",
    "F05_controlled_encrypted",
    "F06_controlled_id_only",
    "F07_synthetic_plaintext",
    "F08_synthetic_minimal",
    "F09_instrumentation_failure",
    "F10_secondary_candidate_only",
    "F11_partial_coverage_positive"
}


def load_json(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def fixtures():
    return sorted(
        p for p in ROOT.iterdir()
        if p.is_dir()
        and (p / "expected.json").is_file()
    )


class ReportingFixtureTests(unittest.TestCase):

    def test_required_fixtures_present(self):

        available = {p.name for p in fixtures()}

        self.assertTrue(
            REQUIRED <= available,
            f"Missing fixtures: {REQUIRED - available}"
        )

    def test_fixture_origins(self):

        for folder in fixtures():

            with self.subTest(fixture=folder.name):

                run = load_json(folder / "run.json")
                expected = load_json(
                    folder / "expected.json"
                )

                self.assertEqual(
                    run["fixture_origin"],
                    "generated_test_data"
                )

                self.assertEqual(
                    expected["fixture_origin"],
                    "generated_test_data"
                )

    def test_matcher_verdicts(self):

        for folder in fixtures():

            with self.subTest(fixture=folder.name):

                expected = load_json(
                    folder / "expected.json"
                )

                report = match_run(folder)

                self.assertEqual(
                    report["label"],
                    expected["expected_verdict"]
                )

                self.assertEqual(
                    report["measurement_quality"],
                    expected["expected_quality"]
                )

    def test_sensitive_field_findings(self):

        for folder in fixtures():

            with self.subTest(fixture=folder.name):

                expected = load_json(
                    folder / "expected.json"
                )

                report = match_run(folder)

                for actual_key, expected_key in (
                    (
                        "confirmed_fields",
                        "expected_confirmed_fields"
                    ),
                    (
                        "potential_exposure_fields",
                        "expected_potential_fields"
                    )
                ):

                    if expected_key in expected:

                        self.assertEqual(
                            sorted(report.get(actual_key, [])),
                            sorted(expected[expected_key])
                        )

    def test_metadata_verification(self):

        for folder in fixtures():

            with self.subTest(fixture=folder.name):

                expected = load_json(
                    folder / "expected.json"
                )

                if "expected_verified_metadata_count" not in expected:
                    continue

                report = match_run(folder)

                verified = report.get(
                    "metadata_validation", {}
                ).get(
                    "verified_metadata_fields", []
                )

                self.assertEqual(
                    len(verified),
                    expected["expected_verified_metadata_count"]
                )

    def test_offline_html_generation(self):

        for folder in fixtures():

            with self.subTest(fixture=folder.name):

                run = load_json(folder / "run.json")

                expected = load_json(
                    folder / "expected.json"
                )

                static = folder / "static.json"

                summary = build_summary(
                    [folder],
                    [static] if static.is_file() else []
                )

                result = html_report(summary, run)

                self.assertIn(
                    expected["expected_verdict"],
                    result
                )

                self.assertIn(
                    run["package"],
                    result
                )

    def test_consolidated_analysis(self):

        paths = fixtures()

        static_paths = [
            folder / "static.json"
            for folder in paths
            if (folder / "static.json").is_file()
        ]

        summary = build_summary(
            paths, static_paths
        )

        self.assertEqual(
            summary["experiment_count"],
            len(paths)
        )

        verdicts = {
            run["label"]
            for run in summary["experiments"]
        }

        self.assertEqual(
            verdicts,
            {
                "Confirmed exposure",
                "Potential exposure",
                "No exposure observed",
                "Inconclusive"
            }
        )

    def test_synthetic_is_not_live_exposure(self):

        for folder in fixtures():

            run = load_json(folder / "run.json")

            if run["delivery_mode"] != "synthetic":
                continue

            with self.subTest(fixture=folder.name):

                report = match_run(folder)

                self.assertEqual(
                    report.get("confirmed_fields", []),
                    []
                )

                self.assertEqual(
                    report.get("fcm_payloads", 0),
                    0
                )


if __name__ == "__main__":
    unittest.main()
