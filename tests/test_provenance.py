import json
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from auditor.contract import build_evidence_plan
from auditor.evidence import read_jsonl_records
from auditor.provenance import (
    EVIDENCE_KEY, count_summary, strip_tags, tag_records,
)
from auditor.summary import summarize_run
from auditor.third_party import evaluate_third_party
from matcher import match_run, read_jsonl

GENERATED = Path(__file__).parent / "fixtures" / "generated"
REPORTING = Path(__file__).parent / "fixtures" / "reporting_v2"


class TagRecordsTests(unittest.TestCase):

    def test_tagged_rows_match_reader_except_tag(self):
        for folder in list(GENERATED.iterdir()) + list(REPORTING.iterdir()):
            path = folder / "fcm.jsonl"
            if not path.is_file():
                continue
            with self.subTest(folder=folder.name):
                tagged = tag_records(read_jsonl_records(path))
                self.assertEqual(strip_tags(tagged), read_jsonl(path))
                for row in tagged:
                    if isinstance(row, dict):
                        self.assertIn("line_number", row[EVIDENCE_KEY])

    def test_line_numbers_survive_bad_lines(self):
        result = match_run(GENERATED / "fixture_malformed_evidence")
        refs = result["field_findings"]["message_body"]["evidence_refs"]
        primary = [r for r in refs if r["evidence_role"] == "primary_sdk_payload"]

        self.assertEqual({(r["source_file"], r["line_number"]) for r in primary},
                         {("fcm.jsonl", 2)})

        # The referenced line really is the matching payload.
        line = (GENERATED / "fixture_malformed_evidence" / "fcm.jsonl") \
            .read_text(encoding="utf-8").splitlines()[1]
        self.assertEqual(json.loads(line)["event"], "fcm_payload")


class ThirdPartyRefTests(unittest.TestCase):

    def setUp(self):
        self.run = build_evidence_plan()
        self.run.update({
            "run_id": "prov", "package": "com.example.chat",
            "status": "fcm_observed", "errors": [], "coverage_gap": False,
            "both_collectors_ready": True,
            "observation_started_at": "2026-12-06T20:00:00Z",
            "finished_at": "2026-12-06T20:01:01Z",
            "device_clock_offset_seconds": 0,
        })
        self.marker = self.run["marker"]
        payload = self.event("fcm_payload", 2,
                             delivery_mode="live",
                             instrumentation_source="firebase_sdk_handle_intent",
                             payload={"action": "com.google.android.c2dm.intent.RECEIVE",
                                      "extras": {"google.message_id": "m1",
                                                 "a.b": self.marker}})
        duplicate = deepcopy(payload)
        duplicate[EVIDENCE_KEY] = {"source_file": "fcm.jsonl", "line_number": 3}
        self.fcm = [
            self.event("hook_ready", 1),
            payload,
            duplicate,
            self.event("observation_finished", 4, timestamp="2026-12-06T20:01:00Z"),
        ]
        self.notifications = [
            self.event("listener_ready", 1, source="notifications.jsonl"),
            self.event("notification_posted", 2, source="notifications.jsonl",
                       text=self.marker),
            self.event("notification_posted", 3, source="notifications.jsonl",
                       timestamp="2026-12-06T19:00:00Z", text=self.marker),
        ]

    def event(self, kind, line, source="fcm.jsonl", **fields):
        return {"run_id": "prov", "package": "com.example.chat", "event": kind,
                "timestamp": fields.pop("timestamp", "2026-12-06T20:00:10Z"),
                EVIDENCE_KEY: {"source_file": source, "line_number": line},
                **fields}

    def finding(self):
        r = evaluate_third_party(self.run, self.fcm, self.notifications)
        return r["field_findings"]["message_body"]

    def test_dotted_key_is_unambiguous(self):
        refs = self.finding()["evidence_refs"]
        primary = [r for r in refs if r["evidence_role"] == "primary_sdk_payload"]

        self.assertEqual(primary[0]["field_path"], ["payload", "extras", "a.b"])
        self.assertEqual(primary[0]["match_type"], "exact_marker")
        self.assertTrue(primary[0]["within_observation_window"])
        self.assertTrue(primary[0]["message_ref"].startswith("sha256:"))

    def test_duplicate_observations_counted_separately(self):
        counts = self.finding()["evidence_counts"]

        self.assertEqual(counts["primary_payload_records"], 2)
        self.assertEqual(counts["distinct_message_ids"], 1)
        self.assertEqual(counts["matching_payload_fields"], 1)
        self.assertEqual(counts["notification_records"], 1)

    def test_out_of_window_notification_kept_as_excluded_ref(self):
        finding = self.finding()
        excluded = finding["excluded_evidence_refs"]

        self.assertEqual([(r["line_number"], r["within_observation_window"])
                          for r in excluded], [(3, False)])
        self.assertNotIn(3, [r["line_number"] for r in finding["evidence_refs"]
                             if r["source_file"] == "notifications.jsonl"])

    def test_count_summary_empty(self):
        self.assertEqual(count_summary([])["primary_payload_records"], 0)


class SummaryRefTests(unittest.TestCase):

    def test_summary_refs_have_no_values_or_routing_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "F01"
            shutil.copytree(REPORTING / "F01_discord_background", run_dir)
            summary = summarize_run(run_dir)

        refs = summary["field_findings"]["message_body"]["evidence_refs"]
        self.assertTrue(refs)
        text = json.dumps(refs)
        self.assertNotIn("AUDIT-BODY", text)
        self.assertNotIn("message_ref", text)
        self.assertNotIn("process_id", text)


if __name__ == "__main__":
    unittest.main()
