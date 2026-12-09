import json
import unittest
from copy import deepcopy
from pathlib import Path

from auditor.compare import compare_run
from auditor.static_view import compare_static_dynamic, parse_location, static_detail
from matcher import match_run, read_tagged

REPORTING = Path(__file__).parent / "fixtures" / "reporting_v2"
GENERATED = Path(__file__).parent / "fixtures" / "generated"


def load(folder, static=None):
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    static = static or json.loads((folder / "static.json").read_text(encoding="utf-8"))
    return static, run, match_run(folder), read_tagged(folder / "fcm.jsonl")


class ParseLocationTests(unittest.TestCase):

    def test_handler_method(self):
        loc = parse_location("Lcom/x/Push; onMessageReceived", ["Lcom/x/Push;"])
        self.assertEqual((loc["class"], loc["method"], loc["discovery"]),
                         ("com.x.Push", "onMessageReceived", "handler_method_constant"))
        self.assertTrue(loc["handler_association"])

    def test_one_hop_and_serializer(self):
        self.assertEqual(parse_location("Lcom/x/Helper; handle", ["Lcom/x/Push;"])["discovery"],
                         "one_hop_callee_constant")
        self.assertEqual(parse_location("Lcom/x/Payload$$serializer;", [])["discovery"],
                         "kotlin_serializer_field")

    def test_found_in_string_or_list(self):
        detail = static_detail({"keys": [
            {"key": "a", "found_in": "Lcom/x/P; m"},
            {"key": "b", "found_in": ["Lcom/x/P; m", "Lcom/x/Q; n"]},
            {"key": "from", "found_in": []},
        ], "handler_classes": ["Lcom/x/P;"]})
        keys = {k["key"]: k for k in detail["keys"]}
        self.assertEqual(len(keys["a"]["locations"]), 1)
        self.assertEqual(len(keys["b"]["locations"]), 2)
        self.assertTrue(keys["from"]["reserved_infrastructure"])
        self.assertTrue(any("base APK" in l for l in detail["limitations"]))


class CompareTests(unittest.TestCase):

    def test_matches_existing_discord_comparison(self):
        folder = REPORTING / "F01_discord_background"
        new = compare_static_dynamic(*load(folder))
        old = compare_run(folder, folder / "static.json")
        for key in ("static_candidate_count", "non_reserved_dynamic_key_count",
                    "overlap_count", "static_only_keys", "dynamic_only_keys",
                    "observed_key_recall_percent"):
            self.assertEqual(new[key], old[key], key)
        self.assertEqual(new["verified_sensitive_fields"], old["confirmed_sensitive_fields"])

    def test_apk_mismatch_not_compared(self):
        static, run, result, fcm = load(REPORTING / "F01_discord_background")
        static = dict(static, apk_sha256="f" * 64)
        self.assertEqual(compare_static_dynamic(static, run, result, fcm),
                         {"status": "not_comparable", "reason": "apk_identity_mismatch"})

    def test_package_mismatch_not_compared(self):
        static, run, result, fcm = load(REPORTING / "F01_discord_background")
        static = dict(static, app="com.other")
        self.assertEqual(compare_static_dynamic(static, run, result, fcm)["reason"],
                         "package_mismatch")

    def test_no_correlated_payload(self):
        folder = REPORTING / "F03_discord_idle"
        self.assertEqual(compare_static_dynamic(*load(folder))["reason"],
                         "no_correlated_payload")

    def test_generalized_app_comparison(self):
        folder = GENERATED / "fixture_calendar_generalized"
        run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
        static = {"app": run["package"], "apk_sha256": run["environment"]["base_apk_sha256"],
                  "handler_classes": [], "keys": [
                      {"key": "event_title", "found_in": "Lcom/c/P; m"},
                      {"key": "location", "found_in": "Lcom/c/P; m"},
                      {"key": "unused_key", "found_in": "Lcom/c/P; m"}]}
        c = compare_static_dynamic(*load(folder, static))
        rows = {r["field"]: r for r in c["rows"]}

        self.assertEqual(c["status"], "compared")
        self.assertIn("event_title", c["verified_sensitive_found_statically"])
        self.assertIn("event_start", c["verified_sensitive_missed_statically"])
        self.assertIn("calendar_id", c["verified_sensitive_fields"])
        self.assertIn("not necessarily a false positive", rows["unused_key"]["interpretation"])
        self.assertNotIn("google.message_id", rows)
        self.assertIn("not the analyzer's overall accuracy", c["interpretation"])


if __name__ == "__main__":
    unittest.main()
