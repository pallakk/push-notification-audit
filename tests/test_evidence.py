import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from auditor.evidence import load_run, read_jsonl_records
from matcher import read_jsonl

FIXTURES = Path(__file__).parent / "fixtures" / "generated"
MALFORMED = FIXTURES / "fixture_malformed_evidence"
CONFIRMED = FIXTURES / "fixture_third_party_confirmed"


def digests(folder):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(folder).iterdir()) if p.is_file()
    }


class ReadJsonlRecordsTests(unittest.TestCase):

    def test_line_numbers_count_blank_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fcm.jsonl"
            path.write_text('{"event": "a"}\n\n   \n{"event": "b"}\n', encoding="utf-8")

            records = read_jsonl_records(path)

        self.assertEqual([r.line_number for r in records], [1, 4])
        self.assertEqual([r.data["event"] for r in records], ["a", "b"])
        self.assertTrue(all(r.source_file == "fcm.jsonl" for r in records))

    def test_bad_lines_are_kept_with_their_line_number(self):
        records = read_jsonl_records(MALFORMED / "fcm.jsonl")

        bad = [(r.line_number, r.readable) for r in records if not r.readable]
        self.assertEqual(bad, [(3, False), (5, False)])
        self.assertEqual(len(records), 5)

    def test_handles_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fcm.jsonl"
            path.write_bytes(b'\xef\xbb\xbf{"event": "a"}\n')

            records = read_jsonl_records(path)

        self.assertTrue(records[0].readable)
        self.assertEqual(records[0].line_number, 1)


class LoadRunTests(unittest.TestCase):

    def test_rows_match_historical_matcher_reader(self):
        for folder in FIXTURES.iterdir():
            if not folder.is_dir():
                continue
            evidence = load_run(folder)
            for name in ("fcm.jsonl", "notifications.jsonl"):
                with self.subTest(folder=folder.name, file=name):
                    self.assertEqual(evidence.rows(name), read_jsonl(folder / name))

    def test_malformed_records_reported_with_location(self):
        evidence = load_run(MALFORMED)

        issues = [(i.code, i.source_file, i.line_number) for i in evidence.issues]
        self.assertEqual(issues, [
            ("unreadable_record", "fcm.jsonl", 3),
            ("unreadable_record", "fcm.jsonl", 5),
        ])

    def test_clean_fixture_has_no_issues(self):
        evidence = load_run(CONFIRMED)

        self.assertEqual(evidence.issues, [])
        self.assertEqual(evidence.run["run_id"], "fixture_third_party_confirmed")
        self.assertEqual(
            sorted(evidence.present_files),
            ["fcm.jsonl", "notifications.jsonl", "run.json"],
        )

    def test_missing_run_json_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fcm.jsonl").write_text("", encoding="utf-8")
            evidence = load_run(tmp)

        self.assertIsNone(evidence.run)
        self.assertIn("run_json_missing", [i.code for i in evidence.issues])

    def test_invalid_run_json_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "run.json").write_text("{not json", encoding="utf-8")
            evidence = load_run(tmp)

        self.assertIsNone(evidence.run)
        self.assertEqual(
            [(i.code, i.source_file) for i in evidence.issues],
            [("unreadable_json", "run.json")],
        )

    def test_missing_folder_is_reported(self):
        evidence = load_run(FIXTURES / "does_not_exist")

        self.assertEqual([i.code for i in evidence.issues], ["run_dir_missing"])

    def test_optional_files_absent_is_not_an_issue(self):
        # A third-party run normally has no trigger.json; that is not an error.
        evidence = load_run(CONFIRMED)

        self.assertNotIn("trigger.json", evidence.present_files)
        self.assertEqual(evidence.issues, [])

    def test_summary_contains_no_evidence_values(self):
        evidence = load_run(CONFIRMED)
        text = json.dumps(evidence.summary())

        self.assertNotIn(evidence.run["marker"], text)
        self.assertNotIn("AUDIT-BODY", text)

    def test_loading_never_modifies_evidence(self):
        for folder in (CONFIRMED, MALFORMED):
            before = digests(folder)
            load_run(folder)
            self.assertEqual(digests(folder), before)


if __name__ == "__main__":
    unittest.main()
