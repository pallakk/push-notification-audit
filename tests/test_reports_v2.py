import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

from auditor import report
from auditor.controls import evaluate_control
from auditor.developer_report import embed_json, render_developer
from auditor.readable_report import render_readable
from auditor.report_model import build_run_model, shareable_model
from matcher import match_run

FIX = Path(__file__).parent / "fixtures"
REPORTING = FIX / "reporting_v2"
GENERATED = FIX / "generated"
ALL_RUNS = sorted(p for p in REPORTING.iterdir() if p.is_dir()) + sorted(
    p for p in GENERATED.iterdir() if p.is_dir())

MALICIOUS = [
    "</script><script>alert('x')</script>",
    "<img src=x onerror=alert(1)>",
    " </SCRIPT >",
    "<!--<script>",
]


def static_for(folder):
    path = folder / "static.json"
    return path if path.is_file() else None


def digests(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.iterdir()) if p.is_file()}


def malicious_copy(tmp):
    run_dir = Path(tmp) / "malicious"
    shutil.copytree(GENERATED / "fixture_third_party_confirmed", run_dir)
    lines = (run_dir / "fcm.jsonl").read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[1])
    for i, text in enumerate(MALICIOUS):
        payload["payload"]["extras"][f"evil_{i}"] = text
        payload["payload"]["extras"][text] = "key is hostile"
    lines[1] = json.dumps(payload)
    (run_dir / "fcm.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    notes = (run_dir / "notifications.jsonl").read_text(encoding="utf-8").splitlines()
    note = json.loads(notes[1])
    note["title"] = MALICIOUS[1]
    notes[1] = json.dumps(note)
    (run_dir / "notifications.jsonl").write_text("\n".join(notes) + "\n", encoding="utf-8")
    return run_dir


class ConsistencyTests(unittest.TestCase):

    def test_presentation_reports_cover_fixture_outcomes(self):
        for folder in sorted(p for p in REPORTING.iterdir() if p.is_dir()):
            with self.subTest(run=folder.name):
                share = shareable_model(build_run_model(folder, static_for(folder)))
                html = render_readable(share)
                self.assertIn("Generated fixture data (not empirical)", html)
                self.assertIn(f'<div class=\'label\'>{share["verdict"]}</div>', html)
                for heading in ("What happened to the information?", "Notification presentation",
                                "Why does this matter?", "Measurement reliability", "Scope and limitations",
                                "A planned value shows intent only"):
                    self.assertNotIn(heading, html)
                self.assertIn("Log records by file", html)
                if share["measurement_quality"] == "complete_within_scope":
                    self.assertNotIn(share["measurement_quality_text"], html)
                else:
                    self.assertIn(share["measurement_quality_text"], html)
                if share["experiment"]["delivery_mode"] == "synthetic":
                    self.assertEqual(share["experiment"]["synthetic_variant"], match_run(folder)["synthetic_variant"])
                    self.assertIn("Synthetic injection example", html)
                    self.assertNotIn("Firebase infrastructure fields are excluded", html)

    def test_verified_metadata_has_exact_record_and_private_artifact_links(self):
        folder = REPORTING / "F01_discord_background"
        result = match_run(folder)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report with spaces"
            report.generate([folder], [static_for(folder)], out)
            html = (out / "dynamic_report.html").read_text(encoding="utf-8")
            share = json.loads((out / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(share["correlated_payloads"], result["correlated_payloads"])
            self.assertEqual(share["exact_cross_source_matches"],
                             result["instrumentation_coverage"]["exact_cross_source_matches"])
            self.assertEqual(share["metadata"]["verified_field_semantics"],
                             {"user_username": "sender_display_name"})
            message = next(f for g in share["findings"] if g["category"] == "message_metadata"
                           for f in g["fields"] if f["name"] == "message_id")
            ref = message["evidence_refs"][0]
            self.assertEqual(message["verification_artifact"], "metadata_validation.json")
            record = json.loads((folder / ref["source_file"]).read_text(encoding="utf-8")
                                .splitlines()[ref["line_number"] - 1])
            for key in ref["field_path"]:
                record = record[key]
            artifact = json.loads((folder / message["verification_artifact"]).read_text(encoding="utf-8"))
            self.assertEqual(record, artifact["expected_values_private"]["message_id"])
            self.assertNotIn(record, html)
            self.assertIn("Sender display name", html)
            self.assertIn("Verification artifact:", html)
            self.assertIn("Unverified candidates", html)
            self.assertIn("Recommended privacy practices", html)
            self.assertIn("Generated fixture data", (out / "static_report.html").read_text(encoding="utf-8"))
            links = {href for href in re.findall(r'href=["\']([^"\']+)', html)
                     if not href.startswith(("#", "https://"))}
            targets = {(out / unquote(href)).resolve() for href in links}
            self.assertTrue(all(path.is_file() for path in targets))
            self.assertLessEqual({(out / "evidence_check.json").resolve(),
                                  (folder / "fcm.jsonl").resolve(),
                                  (folder / "metadata_validation.json").resolve()}, targets)
            self.assertNotIn(str(folder.resolve()), html)

    def test_verdict_same_in_model_matcher_html(self):
        for folder in ALL_RUNS:
            with self.subTest(run=folder.name):
                model = build_run_model(folder, static_for(folder))
                share = shareable_model(model)
                self.assertEqual(share["verdict"], match_run(folder)["label"])
                self.assertEqual(share["measurement_quality"],
                                 match_run(folder)["measurement_quality"])
                html = render_readable(share)
                self.assertIn(share["verdict"], html)
                json.dumps(share)

    def test_clockless_callbacks_are_context_without_an_observed_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "clockless"
            shutil.copytree(GENERATED / "fixture_third_party_confirmed", run_dir)
            path = run_dir / "run.json"
            metadata = json.loads(path.read_text(encoding="utf-8"))
            metadata.pop("device_clock_offset_seconds", None)
            metadata.pop("device_notification_window", None)
            path.write_text(json.dumps(metadata), encoding="utf-8")

            share = shareable_model(build_run_model(run_dir))
            self.assertEqual(share["verdict"], "Confirmed exposure")
            self.assertEqual(share["notification_window"]["inside_window"], 0)
            self.assertEqual(share["notification_window"]["unchecked"], 1)
            self.assertIn("Notification timing could not be verified", render_readable(share))
            self.assertNotIn("A posted notification contained experimental information.", render_readable(share))

    def test_expected_fixture_outcomes(self):
        for folder in sorted(p for p in REPORTING.iterdir() if p.is_dir()):
            expected = json.loads((folder / "expected.json").read_text(encoding="utf-8"))
            share = shareable_model(build_run_model(folder, static_for(folder)))
            with self.subTest(run=folder.name):
                self.assertEqual(share["verdict"], expected["expected_verdict"])
                self.assertEqual(share["measurement_quality"], expected["expected_quality"])


class ShareablePrivacyTests(unittest.TestCase):

    def outputs(self, folder):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            report.generate([folder], [p for p in [static_for(folder)] if p], out)
            return {name: (out / name).read_text(encoding="utf-8")
                    for name in ("dynamic_report.html", "findings.json", "evidence_check.json")}

    def test_discord_private_values_absent(self):
        texts = self.outputs(REPORTING / "F01_discord_background")
        private = ["Captain Pancakes\"", ">Captain Pancakes<", "100000000000000001",
                   "100000000000000002", "fixture-avatar", "fixture-message-F01",
                   "emulator-5556", "fixture-notification-F01", "sha256:"]
        for name, text in texts.items():
            for value in private:
                with self.subTest(output=name, value=value):
                    self.assertNotIn(value, text)
        # The generated audit marker is a safe experimental value.
        self.assertIn("AUDIT-BODY-AB981C73D2A479F6", texts["dynamic_report.html"])

    def test_calendar_only_shareable_inputs_shown(self):
        texts = self.outputs(GENERATED / "fixture_calendar_generalized")
        for name, text in texts.items():
            for value in ("Example Medical Center", "fixture-calendar-0001",
                          "insurance card", "Tomorrow at 9:30"):
                with self.subTest(output=name, value=value):
                    self.assertNotIn(value, text)
        self.assertIn("Appointment with Dr. Pancakes", texts["dynamic_report.html"])

    def test_no_raw_diagnostic_text_in_shareable(self):
        texts = self.outputs(REPORTING / "F09_instrumentation_failure")
        for name, text in texts.items():
            with self.subTest(output=name):
                self.assertNotIn("Frida attach timeout", text)

    def test_shareable_model_is_allowlisted(self):
        model = build_run_model(REPORTING / "F01_discord_background",
                                static_for(REPORTING / "F01_discord_background"))
        share = shareable_model(model)
        self.assertNotIn("private", share)
        text = json.dumps(share)
        self.assertNotIn('"_value"', text)
        self.assertNotIn('"_shareable"', text)
        self.assertNotIn("private_fields", text)
        self.assertNotIn("message_ref", text)


class PrivateReportTests(unittest.TestCase):

    def test_local_private_explorer_links_to_original_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "runs" / "test run with spaces"
            shutil.copytree(REPORTING / "F01_discord_background", run)
            before = digests(run)
            out = root / "results" / "unified" / "test report"
            static = static_for(run)
            report.write_run_outputs(out, run, build_run_model(run, static), static,
                                     None, None, private=True, private_dir=run)
            html = (out / "dynamic_report.html").read_text(encoding="utf-8")
            links = re.findall(r'href="([^"]+)#rec-(fcm|notifications)\.jsonl-(\d+)"', html)
            self.assertEqual({kind for _, kind, _ in links}, {"fcm", "notifications"})
            for href, kind, line in links:
                self.assertIn("test%20run%20with%20spaces", href)
                self.assertEqual((out / unquote(href)).resolve(), run / "developer_report.html")
                self.assertGreaterEqual(len((run / f"{kind}.jsonl").read_text(encoding="utf-8").splitlines()),
                                        int(line))
            self.assertNotIn("developer_report.html", {path.name for path in out.iterdir()})
            self.assertNotIn("manifest_private.json", {path.name for path in out.iterdir()})
            self.assertNotIn("developer_report.html", (out / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual({name: digests(run)[name] for name in before}, before)

    def test_requires_opt_in(self):
        folder = REPORTING / "F01_discord_background"
        with tempfile.TemporaryDirectory() as tmp:
            report.generate([folder], [], Path(tmp) / "a")
            report.generate([folder], [], Path(tmp) / "b", private=True)
            self.assertFalse((Path(tmp) / "a" / "developer_report.html").exists())
            self.assertTrue((Path(tmp) / "b" / "developer_report.html").exists())

    def test_contains_all_captured_fields_and_warning(self):
        html = render_developer(build_run_model(REPORTING / "F01_discord_background"))
        self.assertIn("Do not distribute it publicly", html)
        for value in ("channel_type", "MESSAGE_CREATE", "100000000000000001", "fixture-avatar"):
            self.assertIn(value, html)

    def test_evidence_files_unchanged(self):
        for folder in (REPORTING / "F01_discord_background",
                       GENERATED / "fixture_calendar_generalized"):
            before = digests(folder)
            with tempfile.TemporaryDirectory() as tmp:
                report.generate([folder], [], Path(tmp) / "o", private=True)
            self.assertEqual(digests(folder), before)


class SecurityTests(unittest.TestCase):

    def test_embed_json_cannot_close_script(self):
        text = embed_json({"a": MALICIOUS})
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)
        self.assertNotIn(" ", text)
        self.assertEqual(json.loads(text)["a"], MALICIOUS)

    def test_malicious_values_escaped_in_both_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = malicious_copy(tmp)
            model = build_run_model(run_dir)
            dev = render_developer(model)
            readable = render_readable(shareable_model(model))

        # Only the page's own two script elements may close.
        self.assertEqual(len(re.findall(r"</script", dev, re.I)), 2)
        self.assertEqual(len(re.findall(r"<script", dev, re.I)), 2)
        self.assertNotIn("<img", dev)
        self.assertNotIn("<img", readable)
        self.assertNotIn("<script", readable.lower())
        self.assertNotIn("onerror=alert", readable)

    def test_developer_script_never_uses_innerhtml(self):
        from auditor.developer_report import SCRIPT
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                       "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket",
                       "import("):
            self.assertNotIn(banned, SCRIPT)

    def test_no_external_resources(self):
        model = build_run_model(REPORTING / "F01_discord_background",
                                static_for(REPORTING / "F01_discord_background"))
        for html in (render_readable(shareable_model(model)), render_developer(model)):
            self.assertIsNone(re.search(r'(src|action)\s*=\s*["\']?\s*(https?:)?//', html, re.I))
            links = re.findall(r'href=["\']((?:https?:)?//[^"\']+)', html, re.I)
            self.assertLessEqual(set(links), {
                "https://firebase.google.com/docs/cloud-messaging/encryption",
                "https://developer.android.com/quality/privacy-and-security",
                "https://developer.android.com/reference/android/app/Notification",
            })
            self.assertNotIn("@import", html)
            self.assertIn("Content-Security-Policy", html)

    def test_malicious_report_runs_without_script_execution(self):
        executable = (os.environ.get("REPORT_TEST_BROWSER")
                      or shutil.which("google-chrome") or shutil.which("chromium"))
        if not executable:
            self.skipTest("no headless browser")
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = malicious_copy(tmp)
            out = Path(tmp) / "out"
            report.generate([run_dir], [], out, private=True)
            dialogs, errors, requests = [], [], []
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=executable)
                page = browser.new_page()
                page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("request", lambda r: None if r.url.startswith("file:") else requests.append(r.url))
                for name in ("dynamic_report.html", "developer_report.html"):
                    page.goto((out / name).as_uri())
                    for width in (390, 1280):
                        page.set_viewport_size({"width": width, "height": 900})
                        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
                    if name == "dynamic_report.html":
                        self.assertEqual(page.locator("#evidence-files").count(), 1)
                page.click("text=Payload explorer")
                shown = page.inner_text("#payload-list")
                browser.close()
        self.assertEqual(dialogs, [])
        self.assertEqual(errors, [])
        self.assertEqual(requests, [])
        self.assertIn("<img src=x onerror=alert(1)>", shown)


class FailedReportTests(unittest.TestCase):

    def test_failure_summary_sections(self):
        share = shareable_model(build_run_model(REPORTING / "F09_instrumentation_failure"))
        fs = share["failure_summary"]
        for key in ("attempted", "worked", "failed", "evidence_preserved",
                    "conclusions_still_possible", "why_no_further_conclusions",
                    "how_to_repeat_or_repair"):
            self.assertTrue(fs[key], key)
        self.assertIsNone(shareable_model(build_run_model(
            REPORTING / "F01_discord_background"))["failure_summary"])

    def test_description_never_invents_a_scenario(self):
        share = shareable_model(build_run_model(REPORTING / "F01_discord_background"))
        self.assertEqual(share["experiment"]["description_source"], "configuration")
        self.assertNotIn("private message", share["experiment"]["description"].lower())


class ControlTests(unittest.TestCase):

    def control(self, name):
        return shareable_model(build_run_model(REPORTING / name))["control"]

    def test_inferred_controls_match_expectations(self):
        for name, kind in (("F03_discord_idle", "idle"),
                           ("F04_controlled_plaintext", "known_plaintext"),
                           ("F05_controlled_encrypted", "known_encrypted"),
                           ("F06_controlled_id_only", "known_id_only")):
            with self.subTest(run=name):
                c = self.control(name)
                self.assertEqual(c["control_type"], kind)
                self.assertTrue(c["outcome_matches_expectation"])

    def test_uncontrolled_run_has_no_control(self):
        self.assertIsNone(self.control("F01_discord_background"))

    def test_explicit_control_type_and_mismatch(self):
        run = {"control_type": "known_plaintext", "package": "com.x.y"}
        result = {"label": "Inconclusive", "field_findings": {}}
        c = evaluate_control(run, result)
        self.assertEqual(c["identified_by"], "recorded")
        self.assertFalse(c["outcome_matches_expectation"])

    def test_instrumentation_failure_control(self):
        c = evaluate_control({"control_type": "instrumentation_failure"},
                             {"label": "Inconclusive"})
        self.assertTrue(c["outcome_matches_expectation"])


if __name__ == "__main__":
    unittest.main()
