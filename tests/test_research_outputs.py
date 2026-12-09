import contextlib
import csv
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from auditor import report
from auditor.campaign import (
    CampaignError, FINDING_COLUMNS, build_campaign, load_campaign, to_csv,
)
from auditor.manifest import build_manifest, sha256_file, verify_manifest
from auditor.manifest import main as manifest_main
from auditor.report_model import build_run_model, shareable_model
from auditor.run_compare import compare_models

FIX = Path(__file__).parent / "fixtures"
R = FIX / "reporting_v2"
G = FIX / "generated"


def share(path):
    return shareable_model(build_run_model(path))


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, \
            contextlib.redirect_stderr(io.StringIO()) as err:
        code = fn(*args)
    return code, out.getvalue() + err.getvalue()


class ManifestTests(unittest.TestCase):

    def test_real_checksums(self):
        folder = R / "F01_discord_background"
        manifest = build_manifest(folder, static_path=folder / "static.json")
        for entry in manifest["files"]:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
            path = folder / entry["path"]
            self.assertEqual(entry["sha256"], sha256_file(path))
        self.assertEqual(manifest["evidence_schema_version"], 3)
        self.assertEqual(manifest["evidence_origin"], "generated_test_data")
        self.assertIn("do not", manifest["note"].lower())

    def test_verify_detects_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            shutil.copytree(R / "F01_discord_background", run)
            manifest = build_manifest(run)
            self.assertEqual(verify_manifest(manifest, run), [])

            (run / "fcm.jsonl").write_text("tampered\n", encoding="utf-8")
            (run / "notifications.jsonl").unlink()
            (run / "trigger.json").write_text("{}", encoding="utf-8")
            problems = {(p["path"], p["problem"]) for p in verify_manifest(manifest, run)}

        self.assertEqual(problems, {("fcm.jsonl", "modified"),
                                    ("notifications.jsonl", "missing"),
                                    ("trigger.json", "not_in_manifest")})

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            shutil.copytree(R / "F04_controlled_plaintext", run)
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps(build_manifest(run)), encoding="utf-8")
            self.assertEqual(quiet(manifest_main, ["verify", str(path), str(run)])[0], 0)
            (run / "run.json").write_text("{}", encoding="utf-8")
            code, text = quiet(manifest_main, ["verify", str(path), str(run)])
        self.assertEqual(code, 1)
        self.assertIn("run.json: modified", text)

    def test_shareable_vs_private_manifest(self):
        folder = G / "fixture_calendar_generalized"
        public = build_manifest(folder)
        private = build_manifest(folder, private=True)
        self.assertNotIn("local_paths", public)
        self.assertNotIn("experiment_inputs.json", [f["path"] for f in public["files"]])
        self.assertIn("experiment_inputs.json", [f["path"] for f in private["files"]])
        self.assertIn("local_paths", private)

    def test_report_writes_manifests(self):
        folder = R / "F01_discord_background"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "o"
            report.generate([folder], [folder / "static.json"], out, private=True)
            public = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue((out / "manifest_private.json").is_file())
        self.assertEqual(verify_manifest(public, folder, folder / "static.json"), [])


class CampaignTests(unittest.TestCase):

    def campaign_file(self, tmp, extra=None):
        data = {
            "campaign_name": "Test campaign",
            "experiments": [
                {"run_path": str(R / "F01_discord_background"),
                 "static_path": str(R / "F01_discord_background" / "static.json"),
                 "app_category": "messaging", "app_name": "Discord"},
                {"run_path": str(R / "F03_discord_idle"), "app_category": "messaging"},
                {"run_path": str(G / "fixture_calendar_generalized"), "app_category": "health"},
                {"run_path": str(R / "F09_instrumentation_failure"), "app_category": "test"},
                {"run_path": str(R / "F06_controlled_id_only"), "app_category": "control"},
            ],
            "untested_apps": [{"package": "com.example.health", "app_category": "health",
                               "reason": "Refused to start"}],
        }
        data.update(extra or {})
        path = Path(tmp) / "campaign.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def build(self):
        with tempfile.TemporaryDirectory() as tmp:
            return build_campaign(load_campaign(self.campaign_file(tmp)))

    def test_denominators_and_retained_failures(self):
        data = self.build()
        agg = data["aggregates"]
        # Discord, calendar, controlled receiver (F09 + F06), untested health app.
        self.assertEqual(agg["apps_attempted"], 4)
        self.assertEqual(agg["runs"], 5)
        self.assertEqual(agg["confirmed_among_attempted"]["denominator"], 4)
        self.assertEqual(agg["confirmed_among_measured"]["denominator"],
                         agg["apps_successfully_measured"])
        self.assertIn("out of", agg["confirmed_among_attempted"]["description"])
        verdicts = [e["verdict"] for e in data["experiments"]]
        self.assertIn("Inconclusive", verdicts)
        self.assertIn("Not tested", verdicts)
        self.assertEqual(agg["runs_with_instrumentation_failure"], 1)

    def test_statuses_kept_separate(self):
        data = self.build()
        counts = data["aggregates"]["outcome_counts"]
        self.assertEqual(set(counts), {"confirmed_exposure", "potential_exposure",
                                       "scoped_absence", "inconclusive", "not_tested"})
        apps = {a["package"]: a["outcome"] for a in data["apps"]}
        self.assertEqual(apps["com.example.health"], "not_tested")
        # Strongest result per app: the controlled receiver has a scoped absence
        # (F06) and an inconclusive run (F09).
        self.assertEqual(apps["com.sfgg.pushtest"], "scoped_absence")

    def test_generated_evidence_warning(self):
        self.assertTrue(any("generated" in w for w in self.build()["warnings"]))

    def test_findings_are_normalized_rows(self):
        data = self.build()
        rows = [f for f in data["findings"] if f["package"] == "com.example.calendar"]
        self.assertEqual({r["experimental_field"] for r in rows} >= {"appointment_title",
                                                                     "patient_weight"}, True)
        title = next(r for r in rows if r["experimental_field"] == "appointment_title")
        self.assertEqual(title["semantic_data_category"], "health")
        self.assertTrue(title["evidence_references"][0].startswith("fcm.jsonl:"))

    def test_csv_export_and_formula_guard(self):
        text = to_csv([{"application_name": "=HYPERLINK(\"x\")", "package": "a",
                        "observed_technical_fields": ["x", "y"]}], FINDING_COLUMNS)
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0], FINDING_COLUMNS)
        self.assertTrue(rows[1][0].startswith("'="))
        self.assertEqual(rows[1][FINDING_COLUMNS.index("observed_technical_fields")], "x; y")

    def test_shareable_exports_have_no_private_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            report.generate_campaign(self.campaign_file(tmp), out)
            text = "".join(p.read_text(encoding="utf-8") for p in out.rglob("*")
                           if p.is_file())
            files = {p.name for p in out.rglob("*") if p.is_file()}
        for value in ("100000000000000001", "Example Medical Center", "fixture-avatar"):
            self.assertNotIn(value, text)
        self.assertTrue({"campaign_report.html", "campaign.json", "experiments.csv",
                         "findings.csv", "dynamic_report.html", "manifest.json"} <= files)
        self.assertNotIn("developer_report.html", files)

    def test_invalid_campaigns(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            for content in ("{", json.dumps({"experiments": "x"}),
                            json.dumps({"experiments": [{"run_path": "nowhere"}]})):
                bad.write_text(content, encoding="utf-8")
                with self.subTest(content=content), self.assertRaises(CampaignError):
                    load_campaign(bad)

    def test_relative_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(R / "F01_discord_background", Path(tmp) / "runs" / "a")
            path = Path(tmp) / "c.json"
            path.write_text(json.dumps({"experiments": [{"run_path": "./runs/a"}]}),
                            encoding="utf-8")
            self.assertEqual(len(load_campaign(path)["experiments"]), 1)


class CompareTests(unittest.TestCase):

    def test_plaintext_vs_encrypted_controls(self):
        cmp = compare_models(share(R / "F04_controlled_plaintext"),
                             share(R / "F05_controlled_encrypted"))
        rows = {r["field"]: r for r in cmp["fields"]}
        self.assertEqual(rows["message_body"]["interpretation"],
                         "Exposure reduced within tested scenario")
        self.assertEqual(rows["sender"]["interpretation"], "No observed change")
        self.assertEqual(cmp["comparison_type"], "build_identity_unknown")

    def test_inconclusive_candidate_is_never_improvement(self):
        cmp = compare_models(share(R / "F04_controlled_plaintext"),
                             share(R / "F09_instrumentation_failure"))
        for row in cmp["fields"]:
            self.assertEqual(row["interpretation"], "Cannot establish change")

    def test_different_packages_not_comparable(self):
        cmp = compare_models(share(R / "F01_discord_background"),
                             share(R / "F04_controlled_plaintext"))
        self.assertFalse(cmp["comparable"])
        self.assertTrue(all(r["interpretation"].startswith("Not comparable") for r in cmp["fields"]))

    def test_fields_in_only_one_run(self):
        cmp = compare_models(share(R / "F02_discord_foreground"),
                             share(R / "F01_discord_background"))
        rows = {r["field"]: r for r in cmp["fields"]}
        self.assertEqual(rows["user_id"]["baseline"], "not_tested")
        self.assertEqual(rows["user_id"]["interpretation"], "Newly established finding")
        self.assertEqual(cmp["comparison_type"], "same_build")

    def test_same_run_rejected(self):
        with self.assertRaises(ValueError):
            compare_models(share(R / "F01_discord_background"),
                           share(R / "F01_discord_background"))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, text = quiet(report.main, [
                "--compare", str(R / "F04_controlled_plaintext"),
                str(R / "F06_controlled_id_only"), "--out", str(Path(tmp) / "c")])
            self.assertEqual(code, 0)
            html = (Path(tmp) / "c" / "comparison.html").read_text(encoding="utf-8")
        self.assertIn("never treated as a privacy improvement", html)
        self.assertIsNone(re.search(r'(src|href)\s*=\s*["\']?\s*(https?:)?//', html))

    def test_modes_are_exclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, text = quiet(report.main, [
                "--run", str(R / "F01_discord_background"),
                "--campaign", "x.json", "--out", str(Path(tmp) / "o")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()


class MissingEvidenceTests(unittest.TestCase):

    def test_missing_notifications_file(self):
        folder = G / "fixture_missing_notifications"
        model = build_run_model(folder)
        s = shareable_model(model)
        self.assertEqual(s["verdict"], "Confirmed exposure")
        self.assertEqual(s["measurement_quality"], "partial")
        self.assertIn("LISTENER_UNAVAILABLE", [d["code"] for d in s["diagnostics"]])
        self.assertNotIn("notifications.jsonl", s["evidence_check"]["present_files"])
        listener = next(c for c in s["checks"] if c["check"] == "listener_initialized")
        self.assertEqual(listener["status"], "failed")
