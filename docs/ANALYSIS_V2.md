# Analysis and reporting v0.2

This document describes how saved evidence becomes findings and reports. The offline commands run without an emulator, Android SDK, Frida, Firebase credentials, or internet access. On the v0.2 development branch, the unified dynamic audit uses the same readable report model once usable run evidence is available. The integrated reporting path was tested with generated evidence and a mocked device. Fresh-machine setup and end-to-end validation of the integrated version remain pending.

## Commands

```
# One or more runs (and/or static reports)
python -m auditor.report --run runs/<run_id> --static results/unified/<run_id>/static.json --out reports/<name>
python -m auditor.report --run runs/<run_id> --out reports/<name> --private          # adds the private developer report
python -m auditor.report --run runs/<run_id> --inputs my_inputs.yaml --annotations notes.json --out reports/<name>

# Research campaign across many apps
python -m auditor.report --campaign campaign.json --out research_results

# Field-level comparison of two runs
python -m auditor.report --compare runs/<baseline> runs/<candidate> --out reports/<name>

# Check that evidence still matches a manifest
python -m auditor.manifest verify reports/<name>/manifest.json runs/<run_id> --static <static.json>
```

The offline command writes reports outside run folders. It reads the saved evidence without modifying it.

## Outputs

| File | Shareable? | Contents |
|---|---|---|
| `report.html` | After review | Readable privacy report with field findings, evidence references, and scope |
| `findings.json` | After review | The shareable report model behind `report.html` |
| `manifest.json` | After review | SHA-256 checksums of evidence and static files, versions, configuration |
| `developer_report.html` | **No** (opt-in `--private`) | Full evidence inspector |
| `manifest_private.json` | **No** (opt-in `--private`) | Manifest including private inputs file and local paths |
| `audit_summary.json`, `audit_summary.md` | After review | v0.1 summary format, now with evidence references |
| `audit_report.html` | After review | Legacy HTML report retained for compatibility |
| `evidence_check.json` | After review | Files found, record counts, unreadable lines with line numbers |

The unified dynamic audit writes `report.html`, `findings.json`, `manifest.json`, and the legacy summaries under `results/unified/<run_id>/`. Use the offline command for the evidence inventory, custom inputs, annotations, comparison, campaigns, or the opt-in developer report.

With several `--run` folders, per-run files go into `--out/<run_id>/`. Campaigns add `campaign_report.html`, `campaign.json`, `experiments.csv`, `findings.csv` and `runs/<run_id>/`.

"Shareable" means intended for sharing after researcher review. Redaction is conservative but is not a guarantee of anonymity.

## Pipeline

```
run folder ──► evidence.py (read-only, keeps file + line of every record)
           ──► matcher.match_run
                 ├─ controlled (findings.py)       com.sfgg.pushtest live
                 ├─ synthetic (synthetic_findings) synthetic runs
                 ├─ generalized (generalized.py)   third-party + experiment_inputs file
                 └─ exact marker (third_party.py)  third-party, v3 marker only
               (live_scope.py: shared collection, chronology and window checks)
           ──► report_model.build_run_model   one private model
                 ├─ shareable_model() ──► report.html, findings.json
                 └─ developer_report  ──► developer_report.html (opt-in)
```

## Key rules

- **Verdict and measurement quality are separate.** A confirmed exposure can coexist with partial quality. Problems on a run with a positive finding are "limiting", not "blocking".
- **Notification timing.** Run boundaries and SDK payloads use the host clock; notifications use the device clock. Notifications are checked against the window using `device_notification_window` when recorded, with a one-second tolerance. For historical runs without that window, the evaluator can use the host window plus `device_clock_offset_seconds` with a two-second tolerance. With neither usable timing source, callbacks remain available as unchecked references and stay out of the in-window count and reconstructed preview.
- **Evidence references.** Every match keeps source file, line number, timestamp, event type, instrumentation source, a list field path (keys like `google.message_id` contain dots), match type, strength, window status and capture limitations. Out-of-window matches are kept as excluded references.
- **Evidence strength.** Distinctive values (generated markers, or text with an estimated 60+ bits) are strong. Dates, numbers and short text are weak and only confirm exposure when corroborated by the researcher's `expected_field_path` or by a distinctive value in the same payload. Otherwise they are candidate matches.
- **Encodings.** Base64 and URL encoding are labelled as encodings, never as encryption. Unreadable strings are never assumed to be encrypted.
- **No negative claims for third-party apps.** A missing value never produces "No exposure observed" for a third-party app.
- **Shareable model is allowlisted.** It is built field by field. Captured values appear only when they are generated audit markers or inputs marked `"shareable": true`. Message IDs (even hashed), PIDs, device serials, raw errors and expected metadata values are excluded.
- **Untrusted data.** Reports escape all values. The developer report embeds evidence as JSON with `<`, `>` and `&` escaped and renders it with `textContent` only. Both pages set a Content Security Policy and load nothing external.

## Experiment inputs (private, analysis-side)

The runtime generates a schema v3 `message_body` marker. For third-party experiments that use other fields, put a private `experiment_inputs.json` or `experiment_inputs.yaml` in the run folder, or pass `--inputs` to the offline command:

```json
{
  "inputs_schema_version": 1,
  "run_id": "<run id>",
  "package": "com.example.calendar",
  "scenario": "private_appointment",
  "description": "We created a private appointment in a test account and waited for the reminder.",
  "sensitive_fields": {
    "appointment_title": {"value": "Appointment with Dr. Pancakes", "category": "health",
                          "match_policy": "exact_text", "entry_status": "confirmed_entered",
                          "shareable": true},
    "appointment_date": {"value": "2027-01-17", "category": "health", "match_policy": "typed_date"},
    "reminder_minutes": {"value": 30, "category": "activity", "match_policy": "typed_numeric",
                         "expected_field_path": ["reminder_minutes"]}
  },
  "expected_metadata": {
    "sender_account": {"value": "<controlled id>", "semantic_category": "personal_identity"}
  }
}
```

- `match_policy`: `exact_unique_marker`, `exact_text`, `normalized_text`, `typed_date`, `typed_numeric`, `structured`
- `category` / `semantic_category`: `communication_content`, `personal_identity`, `relationship_metadata`, `health`, `location`, `financial`, `activity`, `account_device_identifier`, `other`, `unknown`
- `entry_status`: `planned` (default) or `confirmed_entered`
- `expected_field_path`: path inside the payload extras, as a list
- If the run also has a valid generated `message_body` marker, it is analyzed too.

All values are private by default.

## Researcher annotations

Stored separately; never written into evidence:

```json
{"annotations_schema_version": 1,
 "fields": {"notif_type_id": {"meaning": "Notification category", "category": "other",
                              "note": "Seen in app settings"}}}
```

Keys can be a field name or a dotted path.

## Metadata verification levels

`independently_verified` (captured value equals a controlled expected value in a payload correlated by a distinctive value), `researcher_annotated`, `heuristic_candidate`, `infrastructure`, `unclassified`. Identifiers are compared by full-value equality, never substring. Discord's `metadata_validation.json` runs through the same verifier and is used as a regression test.

## Controls

Recognized from `run.json` `control_type` when recorded, otherwise inferred only from the controlled sender mode (`leaky`, `encrypted`, `sync`) or an idle scenario name. Each report states the control's purpose, expected outcome and whether the outcome matched.

## Campaign file

```json
{"campaign_name": "Notification privacy in Android health applications",
 "experiments": [{"run_path": "./runs/r1", "static_path": "./results/unified/r1/static.json",
                  "inputs_path": "./runs/r1/experiment_inputs.json",
                  "app_category": "health", "app_name": "Example Health"}],
 "untested_apps": [{"package": "com.example.other", "app_category": "health",
                    "reason": "Refused to run on the emulator"}]}
```

Each app is counted once by its strongest result. Not tested, inconclusive, potential, confirmed and scoped absence stay separate. Every proportion lists numerator and denominator (for example, confirmed apps out of successfully measured apps, and out of all attempted apps).

## Known limitations of this workstream

- The integrated reporting pipeline has offline and mocked-device validation. New authorized device experiments remain pending.
- Static analysis covers the base APK only.
- Weak-match corroboration supports field mappings and co-located distinctive values; repeated controlled changes and baseline comparison are not automated yet.
- Diagnostic reports for failures before a run folder exists need setup metadata from the runtime.
