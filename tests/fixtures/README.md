# Test fixtures

## `reporting_v2/` — GENERATED TEST DATA (from Disha)

Eleven fixtures (F01 to F11) covering the main experiment outcomes, each with an `expected.json` verdict. Checked by `tests/test_reporting_fixtures.py`. See `reporting_v2/README.md`.

## `generated/` — GENERATED TEST DATA

Every file in `generated/` is invented. No value was captured from a real device, app, account or Firebase project. Do not present these files as empirical evidence.

Each `run.json` and `static_example_chat.json` carries `"fixture_origin": "generated_test_data"`.

Regenerate them with:

```
python tests/fixtures/make_generated.py
```

| Fixture | What it represents | Expected verdict | Expected quality |
|---|---|---|---|
| `fixture_third_party_confirmed` | Exact body marker in a primary Firebase SDK payload, all collection checks pass | Confirmed exposure | complete_within_scope |
| `fixture_third_party_no_marker` | A payload arrived, but the marker is not in it | Inconclusive | inconclusive |
| `fixture_malformed_evidence` | Same confirmed payload, plus a broken JSON line (line 3) and a non-object line (line 5) in `fcm.jsonl` | Confirmed exposure | partial |
| `fixture_missing_notifications` | Confirmed payload, but `notifications.jsonl` is missing | Confirmed exposure | partial (listener unavailable) |
| `fixture_calendar_generalized` | Calendar app, no message-body marker; typed inputs in `experiment_inputs.json` (text, date, number, Base64-encoded note, metadata) | Confirmed exposure | complete_within_scope |
| `fixture_weak_match_only` | Only a date and a number match; nothing corroborates them | Inconclusive (candidate matches) | inconclusive |
| `static_example_chat.json` | Static analysis output for the same fake APK hash | n/a | n/a |

## `sanitized/` (not yet created)

Reserved for sanitized evidence derived from real runs, supplied by Disha after review. Those fixtures must be labeled `sanitized_development_fixture`, and sanitization must keep values consistent across every file in a run (markers, message IDs, package, timestamps, receipts).

Never commit Firebase credentials, account tokens, raw private conversations or unsanitized captures.
