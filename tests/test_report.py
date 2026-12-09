import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auditor import report
from matcher import match_run

REPO = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures" / "generated"
STATIC = FIXTURES / "static_example_chat.json"

EXPECTED = {
    "fixture_third_party_confirmed": ("Confirmed exposure", "complete_within_scope"),
    "fixture_third_party_no_marker": ("Inconclusive", "inconclusive"),
    "fixture_malformed_evidence": ("Confirmed exposure", "partial"),
}

OUTPUTS = {"static.json", "static_report.html", "dynamic_report.html",
           "findings.json", "evidence_check.json", "manifest.json"}


def digests(folder):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(folder).iterdir()) if p.is_file()
    }


def quiet_main(argv):
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()) as err:
        code = report.main(argv)
    return code, err.getvalue()


class FixtureLabelTests(unittest.TestCase):

    def test_every_generated_fixture_is_labeled(self):
        labeled = [STATIC] + [p / "run.json" for p in FIXTURES.iterdir() if p.is_dir()]
        for path in labeled:
            with self.subTest(path=path.parent.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(data["fixture_origin"], "generated_test_data")


class OfflineReportTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "report"

    def tearDown(self):
        self.tmp.cleanup()

    def test_each_fixture_produces_expected_verdict(self):
        for name, (label, quality) in EXPECTED.items():
            with self.subTest(fixture=name):
                out = self.out / name
                code, _ = quiet_main(["--run", str(FIXTURES / name),
                                      "--static", str(STATIC), "--out", str(out)])

                self.assertEqual(code, 0)
                self.assertEqual({p.name for p in out.iterdir()}, OUTPUTS)

                run = json.loads((out / "findings.json").read_text(encoding="utf-8"))
                self.assertEqual((run["verdict"], run["measurement_quality"]), (label, quality))

    def test_verdict_matches_matcher_directly(self):
        for name in EXPECTED:
            with self.subTest(fixture=name):
                summary, _ = report.generate([FIXTURES / name], [], self.out / name)
                self.assertEqual(
                    summary["experiments"][0]["label"],
                    match_run(FIXTURES / name)["label"],
                )

    def test_verdict_consistent_between_json_and_html(self):
        report.generate([FIXTURES / "fixture_third_party_confirmed"], [STATIC], self.out)

        html = (self.out / "dynamic_report.html").read_text(encoding="utf-8")
        self.assertIn("Confirmed exposure", html)

    def test_static_matches_run_by_apk_hash(self):
        summary, _ = report.generate(
            [FIXTURES / "fixture_third_party_confirmed"], [STATIC], self.out)

        self.assertEqual(
            summary["static_analysis"][0]["matching_experiment_ids"],
            ["fixture_third_party_confirmed"],
        )

    def test_static_only_report(self):
        code, _ = quiet_main(["--static", str(STATIC), "--out", str(self.out)])

        self.assertEqual(code, 0)
        self.assertEqual({p.name for p in self.out.iterdir()}, {"static.json", "static_report.html"})
        self.assertEqual((self.out / "static.json").read_bytes(), STATIC.read_bytes())
        html = (self.out / "static_report.html").read_text(encoding="utf-8")
        self.assertIn("Generated fixture data", html)

    def test_multiple_runs_in_one_report(self):
        runs = [FIXTURES / name for name in EXPECTED]
        summary, check = report.generate(runs, [STATIC], self.out)

        self.assertEqual(summary["experiment_count"], 3)
        self.assertEqual(len(check["runs"]), 3)
        self.assertTrue((self.out / "experiment_matrix.json").is_file())

    def test_batch_rejects_unsafe_and_duplicate_output_folder_names(self):
        for names in (["valid_run", "invalid/name"], ["valid_run", "CON"],
                      ["valid_run", "VALID_RUN"]):
            with self.subTest(names=names), self.assertRaises(report.ReportInputError):
                report.run_output_folders(self.out, [{"run_id": name} for name in names])
        self.assertFalse(self.out.exists())

    def test_evidence_check_reports_malformed_lines(self):
        _, check = report.generate([FIXTURES / "fixture_malformed_evidence"], [], self.out)

        lines = [(i["source_file"], i["line_number"]) for i in check["runs"][0]["issues"]]
        self.assertEqual(lines, [("fcm.jsonl", 3), ("fcm.jsonl", 5)])

    def test_evidence_files_unchanged(self):
        folders = [FIXTURES / name for name in EXPECTED]
        before = {f.name: digests(f) for f in folders}
        static_before = hashlib.sha256(STATIC.read_bytes()).hexdigest()

        report.generate(folders, [STATIC], self.out)

        self.assertEqual({f.name: digests(f) for f in folders}, before)
        self.assertEqual(hashlib.sha256(STATIC.read_bytes()).hexdigest(), static_before)

    def test_html_has_no_external_resources(self):
        report.generate([FIXTURES / "fixture_third_party_confirmed"], [STATIC], self.out)

        html = (self.out / "dynamic_report.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r'(src|action)\s*=\s*["\']?\s*(https?:)?//', html, re.I))
        self.assertNotIn("@import", html)

    def test_rejects_output_inside_run_folder(self):
        run = FIXTURES / "fixture_third_party_confirmed"
        before = digests(run)

        code, err = quiet_main(["--run", str(run), "--out", str(run / "report")])

        self.assertEqual(code, 2)
        self.assertIn("outside the run folder", err)
        self.assertFalse((run / "report").exists())
        self.assertEqual(digests(run), before)

    def test_missing_run_json_fails_without_output(self):
        empty = Path(self.tmp.name) / "empty_run"
        empty.mkdir()

        code, err = quiet_main(["--run", str(empty), "--out", str(self.out)])

        self.assertEqual(code, 2)
        self.assertIn("run.json is missing or unreadable", err)
        self.assertFalse(self.out.exists())

    def test_missing_static_fails_without_output(self):
        code, err = quiet_main(["--static", str(FIXTURES / "nope.json"), "--out", str(self.out)])

        self.assertEqual(code, 2)
        self.assertIn("static report not found", err)
        self.assertFalse(self.out.exists())

    def test_requires_some_input(self):
        code, err = quiet_main(["--out", str(self.out)])

        self.assertEqual(code, 2)
        self.assertIn("exactly one of", err)


class NoDeviceDependencyTests(unittest.TestCase):

    def test_report_imports_no_device_or_cloud_libraries(self):
        code = (
            "import sys, auditor.report; "
            "bad = {'frida', 'androguard', 'firebase_admin', 'google.cloud'} & set(sys.modules); "
            "print(sorted(bad))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=REPO,
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "[]")


if __name__ == "__main__":
    unittest.main()
