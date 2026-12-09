# Analysis and reporting v0.2

This document describes how saved evidence becomes findings and reports. The offline commands run without an emulator, Android SDK, Frida, Firebase credentials, or internet access. Static APK analysis and runtime experiments have separate primary HTML reports. A live or synthetic audit that also runs static analysis writes `static_report.html` and `dynamic_report.html` in the same unique output folder. The dynamic report links to the static report and includes a comparison when the evidence is comparable.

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
| `static_report.html` | After review | Standalone APK code analysis; no dynamic findings |
| `dynamic_report.html` | After review | Standalone runtime experiment or attempt report; no detailed static inventory |
| `static.json` | After review | Static analysis results and APK identity |
| `findings.json` | After review | Shareable dynamic report model, including correlated payload count, exact cross-source matches, verified metadata semantics, and synthetic variant where recorded |
| `manifest.json` | After review | SHA-256 checksums of evidence and static files, versions, configuration |
| `developer_report.html` | **No** | Local payload explorer, stored under `runs/<run_id>/` for audits and available with `--private` for offline reports |
| `manifest_private.json` | **No** | Manifest including private inputs file and local paths |
| `evidence_check.json` | After review | Files found, record counts, unreadable lines with line numbers |

Static analysis is saved before device provisioning or app onboarding. If a later dynamic stage fails, the completed static report remains and `dynamic_report.html` describes the failed or incomplete attempt. Default single-experiment output uses the canonical filenames above. The separate `auditor.summary` command still provides legacy summary exports on request.

The **Evidence & Output Files** section reports availability at generation time. Links use paths relative to the HTML file. Private captures on another Windows volume remain accessible through the original evidence directory and have no relative link. `evidence_check.json` counts log records, including diagnostic and lifecycle events. The dynamic overview separately counts SDK payloads, secondary candidates, and notification callbacks. **View evidence** lists recorded line numbers and field paths and can open the corresponding record in the private explorer. The shareable HTML contains redacted references.

With several `--run` folders, per-run files go into `--out/<run_id>/` and `experiment_matrix.json` summarizes the selected runs. Campaigns add `campaign_report.html`, `campaign.json`, `experiments.csv`, `findings.csv` and `runs/<run_id>/`.

New comparisons mark the filter as `delivery_infrastructure_v2`. The same
infrastructure rules used for payload classification now exclude keys such
as `__sound` and `google.message_id` from both key sets before computing overlap
and static-only fields. For example, the generated Discord background fixture
changes from 12 of 13 observed fields (92.31%) to 12 of 12 (100%). These
percentages describe that fixture’s correlated observations. Previously
generated reports and historical empirical results keep their original values.

"Shareable" means intended for sharing after researcher review. Redaction is conservative but is not a guarantee of anonymity.

## Generalized live experiment types

The audit modes remain `static`, `live`, and `synthetic`. A live run may be a `messaging`, `custom_inputs`, or `exploratory` experiment. Messaging retains the generated marker. Custom inputs reuse the versioned private input schema and typed matching: weak dates, amounts, and short text need a researcher-specified field path or independent distinctive corroboration. Exploratory capture requires no inputs and yields observed fields with heuristic candidates only; it cannot verify that a researcher-entered value was exposed.

The Frida agent records attempted, installed, and unavailable hooks per process. It probes Firebase `handleIntent(Intent)`, the standard `onMessageReceived(RemoteMessage)` callback, and statically identified manifest services whose callback signature is independently present on the runtime Firebase base class. For obfuscated callback argument types, it reads only a verified RemoteMessage-like Bundle field. The secondary Bundle hook initializes independently and never establishes FCM origin by itself. Different class loaders and ADB-visible package processes are tried; isolated, short-lived, or otherwise undiscoverable processes may still be missed. Telegram 13.4.6's APK structure motivated the obfuscated-callback path, but its live behavior has not yet been validated.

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
                 ├─ shareable_model() ──► dynamic_report.html, findings.json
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

In unified Windows audits, use `-Inputs` or `-EnterInputs`. The former accepts this schema without a run ID or package and binds missing identity fields to the current run. Entered values are private by default. `-Explore` produces the private inspector even when no experimental value matches.
For a messaging experiment with independently known identifiers only, leave
`sensitive_fields` empty and provide `expected_metadata`. The audit still
prints the generated message marker, which can correlate the payload before
the identifier values are compared. The controlled receiver uses its fixed
sender protocol.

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
- An incomplete attempt can exist without a collection folder. Use `attempt_path` in a campaign manifest to retain that outcome and count the app as attempted when its identity is known. Use the collection folder instead when reviewing partial run evidence.
