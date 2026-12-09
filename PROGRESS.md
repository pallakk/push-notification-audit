# Progress Report: Push Notification Privacy Audit

**Project:** Making Android Push Notification Privacy Audits Reproducible
**Course:** EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026
**Team:** Pallak Dhabalia (`pallakk`), Disha Saxena
**Final deadline:** December 7, 2026

> **Research question:** What sensitive information crosses the boundary between Android applications and third-party push notification services, and how does that relate to users' expectations of privacy?

---

## How to use this file

- Add new entries to the **top** of the Progress Log (newest first).
- Every entry needs: **date**, **who**, **what was done**, and **result / evidence** (commit, screenshot, log file, link).
- Tick off items in Next Steps when they're done and move them into the log.
- Use the **Notes & Questions** section at the bottom to leave messages for each other. Sign with your name and the date.
- Never commit the Firebase service account key or any real personal data.

Entry template:

```markdown
### YYYY-MM-DD: Short title
**Who:** Pallak / Disha
**What:** What was done, step by step.
**Result:** What happened, what worked, what didn't.
**Evidence:** Commit hash, file path, screenshot, or link.
**Blockers / follow-ups:** Anything left open.
```

---

## Progress Log

### 2026-12-09: Isolate Firebase callback extraction failures

The researcher confirmed the RPC fix in Discord live run
`20261209T173756Z_03da108d58`: one primary SDK payload, one Android notification,
verified background state, and Confirmed exposure. An application callback
error limited coverage and caused the collector to reattach.

The agent now casts Java map entries and reflected Bundles to their usable
types. Runtime errors identify the hook class, method, argument, and failing
operation. Callback errors are still recorded as partial coverage, while an
installed `handleIntent` hook can continue on the same attachment.

`npm run build:frida:live` passed. The 32 focused tests passed. The full suite
ran 415 tests with 414 passing and one optional browser test skipped. Tests
reproduced the extraction issue with mocked Java bridge objects. The latest
callback fix still needs a live retry. No device operations were performed.

### 2026-12-09: Live Frida bundle configuration

The live collector now loads the compiled bundle byte for byte and passes
static handler classes and the current disabled-hook cache via Frida RPC
on every attachment. The agent waits for configuration and only signals
readiness once at least one hook is installed. Secondary-only capture
remains available with separate capability reporting.

`npm run build:frida` rebuilt both agents. The 13 focused tests passed,
including the compiled package length, RPC transfer on reattachment, and
primary-only, secondary-only, and failed startup cases. The full suite
ran 413 tests with 412 passing and one optional browser test skipped.
Live Discord validation is pending. No emulator operations were performed.

### 2026-12-09: Presentation reports and original evidence links

Simplified the dynamic report and removed duplicate default HTML and summary
exports. Canonical JSON preserves correlated payload and agreement counts,
verified metadata semantics, and synthetic variants. Multi-run aggregation
and explicit legacy, comparison, and campaign exports remain available.
Local audits now save the private explorer in the original run folder.
Findings link to redacted record locations and, when available, directly to
the corresponding private explorer records.

The full suite ran 410 tests, with 409 passing and the optional Playwright
test skipped. Generated a fresh static-only pair and a six-file dynamic
report set. Chrome opened the fixture static report at 390 px and the
dynamic report at 1280 px, then opened the exact FCM and notification records
from a private report folder with spaces. All five fixture manifest entries
verified. The PowerShell parser and `git diff --check` passed.

The shared infrastructure filter changed the generated Discord example
from 12 of 13 relevant observed fields to 12 of 12 by excluding `__sound`.
Saved historical results and raw evidence were preserved. Cross-volume
Windows paths cannot be relative and appear without hyperlinks. No new
live device experiment was performed.

### 2026-12-09: Consistent application identity across reports

Static, dynamic, and failed-attempt reports now share label resolution and
show the package and recorded version below the heading. Live and synthetic
collectors save the label and version from APK metadata tied to the installed
APK hash. Older runs use recorded labels, matching APK metadata when supplied,
or the package identifier.

The focused identity and report suite passed 11 tests using mocks and generated
fixtures. The full unittest suite ran 407 tests, with 406 passing and the
optional browser check skipped. No device validation was performed.

### 2026-12-09: DEX evidence for static candidate keys

The analyzer now records selected DEX instructions for the existing key
locations. The static report shows them in expandable sections and keeps
plain locations for older results. The APK identity section explains how
to use the SHA-256 hash to reproduce an analysis with the same file.

The focused suite passed 16 tests using mocked DEX instructions and saved
fixtures. The full unittest suite ran 404 tests, with 403 passing and the
optional browser test skipped. No APK or device experiment was needed for
this change.

### 2026-12-09: Report copy and file table refinements

Updated the requested static report copy and simplified the visible file
tables in both report types. Each table omits its own report and shows one
file/path cell per artifact. Internal privacy classifications remain intact.
The focused report suite passed 47 tests with one browser check skipped.
`.\.venv\Scripts\python.exe -m unittest discover -s tests -q` ran 402 tests,
with 401 passing and the optional browser check skipped. Live validation
remains in the backlog.

### 2026-12-09: Generalized live workflows and adaptive instrumentation
**Who:** Disha
**What:** Added live experiment selection for messaging, custom inputs, and
exploratory capture; generalized triggers and lifecycle metadata; kept synthetic
injection separate. Added capability-based Firebase hooks, manifest callback
fallback, secondary-process discovery, observation deduplication, and separate
static/dynamic reports. Added regression coverage and corrected the README's
process coverage description.
**Result:** Focused regression command passed 35 tests. The full suite passed
402 tests with one skipped. `npm run build:frida:live` and the PowerShell parser
check for `audit.ps1` passed. The skipped test is the malicious-report browser
test: this environment has Chrome but not the optional Playwright Python
package. `git diff --check` found no whitespace errors (only line-ending
warnings).
**Limitations / follow-ups:** No new live Telegram, Discord, health/calendar,
or physical-device experiment was performed. Named package processes are
discovered through ADB; isolated and short-lived processes may still be missed.
The browser viewport/security test requires the optional Playwright package.
**Next:** Researcher-run authorized live validations listed in
`VALIDATION_BACKLOG.md`.

### 2026-12-09: APK-first audit and host-only setup

Added host-only setup for Python, agent builds, and SDK tooling. Full
setup retains emulator provisioning. The audit saves static analysis and
the APK fingerprint before managed discovery, prefers compatible AVDs,
and checks stored specifications and observable ABIs. It reuses the same
attempt and verifies the APK hash before continuing.

**Validation:** Host-only setup succeeded on the prepared Windows host
with no change to the ADB inventory. An API 35-minimum generated APK
produced a compatibility report without launching or installing anything.
A separate generated APK preserved its static findings in the same
attempt when the selected device was unavailable. A read-only chooser
probe selected the existing managed API 34 AVD for an x86_64 APK.
The full suite passed 388 tests with Chrome browser checks enabled.

The SDK manager deprecation warning reproduced during host-only setup.
The existing SDK tooling completed successfully. The separately reported
devices.xml warnings did not recur in that check. Independent fresh-machine
provisioning and live validation remain pending.

### 2026-12-09: Detached launch and targeted repair verified

Through `audit.ps1`, the original managed API 34 AVD at `emulator-5556`
started with SwiftShader and separate startup logs. Boot and System UI checks
passed, Frida was restored, and the command exited after producing the expected
report for a deliberately absent package. This check was headless. Under the
same device identity protections and an exclusive lock, temporarily restarting
ADB without root triggered targeted root restoration and collector reassessment.
Temporarily revoking the audit listener permission triggered the listener-only
repair. Both repairs restored readiness. The separate validation AVD was untouched.

Two generated static audits also produced separate primary HTML reports. The
patched dynamic report and private inspector passed Chrome desktop and mobile
checks using generated evidence. Controlled receiver, Discord, and rooted-phone
empirical experiments remain pending.

### 2026-12-09: Failure artifacts, report inventory, and recovery implementation

Added attempt records outside collection evidence, explicit onboarding
blocks and cancellation, static fallback reports, local notification
snapshots, and campaign accounting for attempts. A generated APK audited
against an unavailable emulator retained its static findings and fingerprint
and produced a report marked not evaluated. Generated regressions cover
selected failure stages and interruption.

Introduced configurable graphics, isolated launch logs, post-boot checks,
managed root restoration, and setup reuse. An initial SwiftShader launch
through audit.ps1 reached API 34 startup and restored Frida. The captured
terminal command stayed open until the process stopped. A subsequent launch
uses explicit detached process and handle flags.

Reused the static design in dynamic and private reports and added a
mode-aware Evidence & Output Files section. Chrome tests exercised
shareable and private layouts at desktop and mobile widths. Added
private typed input configuration and prompts, an exploratory mode,
and an opt-in USB workflow for already-rooted ARM64 phones. Physical
device behavior is covered by mocks and awaits authorized hardware.

An npm audit identified three moderate entries in the locked JavaScript
toolchain (frida, frida-compile, and minimatch). No lockfile changes were made.

### 2026-12-09: Researcher-reported clean-checkout validation

Disha tested `feat/runtime-v2` in the fresh clone `C:\Users\Dell\push-audit-validation` using:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites -Name PushPrivacy-Validation -Port 5558
```

All six setup stages completed and printed ENVIRONMENT READY. Python 3.13.14,
JDK 17.0.21, and Node.js 26.13.0 were available. A new Python environment
installed the pinned dependencies and built both Frida agents. Of 365 tests,
364 passed and one was skipped. SDK components and host acceleration were
reused. The new Google APIs API 34 x86_64 AVD used Pixel 5, 4096 MB RAM,
four CPU cores, and 8 GB storage. Frida 17.24.3 passed checksum and
connectivity checks. The listener was installed, granted access, and passed
the independent shell notification smoke test (`runs/smoke_1d4eec6ed750`).
The environment manifest was generated. This was a clean checkout on an
already prepared host. Nonfatal warnings included three moderate npm
vulnerabilities, SDK manager deprecation messages, and devices.xml loading
errors. Dependency updates need compatibility review.

A legitimate WhatsApp APK (com.whatsapp 2.26.48.75; minimum API 23, target API
36; arm64-v8a, armeabi-v7a, x86, x86_64) produced a static HTML report. The
handler was `com.whatsapp.infra.push.GcmListenerService`. Candidate keys
were `notify` and `pjid`. Decryption and network API heuristics returned
false. Base APK SHA-256:
`8f3e9509a198e4a435a0ce8655a48bc8845cf870ff44254c1a829cef96aa260c`.
The keys' meanings were unverified and the heuristic results provide no
evidence of confidentiality. Installation and launch succeeded. Registration
was blocked by a temporary-unavailability error and a reported ROM warning.
The cause was unverified. Dynamic FCM exposure was not evaluated.

The emulator displayed a black screen after boot while ADB reported it awake.
Logs showed gfxstream/OpenGL errors, including glTexImage2D 0x502 and
glPixelStorei 0x501. SwiftShader made the window usable after an initial System
UI ANR. Ctrl+C terminated a foreground launch. A subsequent detached
Start-Process launch exposed the missing targeted ADB root recovery.

Pallak cloned the branch, installed Python dependencies, and built an offline
report from a generated fixture. Winget source errors and institutional
installation policy blocked Java and Node.js on her managed Windows computer.
Independent dynamic setup remains pending.

### 2026-12-09: Static report redesign

**What:** Added an app-specific static HTML title using the APK label, with
optional public homepage and APK source links. Clarified candidate keys,
decryption references, and network API references. Kept code locations and
the APK fingerprint available for review.

**Result:** All 365 tests passed, including the browser security check.
A generated APK verified label extraction and source links through
`audit.ps1`. The static layout was reviewed in Chrome on desktop and mobile
widths using generated data.

### 2026-12-08: Managed emulator targeted repair validated

**What:** Verified the managed API 34 `PushPrivacy-Audit` AVD at
`emulator-5556` and held its audit lock throughout the check. Stopped
only the Frida server process and ran the existing targeted repair.

**Result:** Readiness reported only `frida_stopped`. Repair reused the
verified Frida 17.24.3 binary, restarted the server, and confirmed process
enumeration and environment readiness. Full setup did not run.

**Next:** Fresh Windows setup and authorized end-to-end experiments.

### 2026-12-08: Offline integration ready for device validation

**What:** Combined Pallak's analysis branch and Disha's runtime changes.
Unified dynamic audits now write the readable report, structured findings,
and integrity manifest. Multi-run and campaign reports validate output
folder names before writing.

**Decision:** When a historical run lacks a usable device window or offset,
keep the callbacks as unchecked references. Exclude them from the in-window
count and reconstructed preview. A separately confirmed in-window SDK
observation keeps its finding.

**Result:** All 365 tests passed with Playwright and local Chrome, including
all eleven reporting fixtures and the browser test. The combined audit
entry point was exercised with generated live evidence and a mocked device.

**Next:** Fresh Windows setup, managed-emulator targeted repair, and
authorized end-to-end experiments remain pending before the v0.2 tag.

### 2026-12-08: Combined runtime and analysis review

**What:** Fetched Pallak's ten commits through `4389afa` and combined them
with runtime `9df2621` in an isolated worktree. The merge had no conflicts.
Connected the unified dynamic audit to the readable report, findings,
and evidence manifest in that checkout.

**Result:** The combined suite ran 363 tests with one browser test skipped.
A mocked live audit using generated evidence produced the new outputs
alongside the existing HTML report. The late-notification reproduction
now excludes the callback with either explicit device bounds or a clock
offset. Historical runs with neither keep callbacks with a timing
limitation. No empirical data was used.

**Next:** Review the clockless fallback and validate report output folder
names in the multi-run CLI. Run the browser test and validate the
combined workflow on an authorized managed emulator. Runtime and
analysis branch tips were not advanced.

### 2026-12-08: Analysis branch discovery and integration review

**What:** Fetched the configured GitHub remote and checked branch and PR
refs. The planned `feat/analysis-reporting-v2` ref was unavailable.
The older cached `pallak/analysis` ref points to `d267beb`. Its analyzer
and matcher source already entered the runtime history via `63f4b70`.

**Result:** The current runtime baseline passed all 205 tests. A
generated third-party test demonstrated that a notification four
minutes after the observation ended still appears in the report's
notification hits. The SDK payload was in-window, so the confirmed
SDK finding remains valid in this example.

**Blockers / follow-ups:** Obtain the updated analysis branch URL, PR,
or commit SHA. Review the combined code in an isolated checkout and
verify that notification correlation uses the recorded window and
handles historical runs with missing device-clock bounds.

### 2026-12-08: Live observation clock bounds

**Who:** Disha runtime workstream, with AI-assisted implementation.

**What:** Recorded the host UTC finish and Android UTC notification window
for live observations using the existing synthetic-run window format.
The runtime records a failure when the device clock moves backwards.
The README describes units, precision, and missing-field behavior.

**Result:** `.\.venv\Scripts\python.exe -m unittest discover -s tests -q`
passed all 205 tests. The additional test covers a one-second window
and a backwards device clock. Commit `9df2621`.

**Limitations and next task:** Validate the windows with authorized
repeat and interrupted runs. Pallak owns the interpretation and
correlation of these bounds.

### 2026-12-08: APK preflight, onboarding, and observation readiness

**Who:** Disha runtime workstream, with AI-assisted implementation.

**What:** Added manifest preflight before emulator preparation, with SDK and
ABI checks and diagnostics for malformed APKs or declared split dependencies.
The installed-package path and existing identity checks remain available.
Onboarding now supports notification settings, retry, an explicit permission
limitation, and cancellation. Live and synthetic runners recheck listener
heartbeat and target process at the observation boundary. Runtime metadata
records explicit onboarding permission limitations where applicable.

**Result:** The full unittest suite passed with 204 tests, including all eleven
reporting fixtures. A generated API 33 APK passed preflight for API 34 and
was rejected for API 30. The PowerShell static entry point generated JSON
and HTML for that APK. The dynamic wrapper rejected a generated malformed
APK before device preparation. PowerShell parser checks passed.
Commit `df46b5b`.

**Limitations and next task:** No private APK or empirical notification
experiment was used. Validate controlled synthetic and live onboarding,
interruption, and repeated-run behavior under the authorized research
protocol. Coordinate any changes to scenario-field placement or shared
evidence semantics with Pallak.

### 2026-12-08: Host readiness and managed emulator reuse

**Who:** Disha runtime workstream, with AI-assisted implementation.

**What:** Verified the inherited discovery code and 191-test baseline;
the proposed host-readiness module and tests were absent. Added consistent
SDK/ADB resolution, bounded host probes, pinned dependency and bundle
checks, managed AVD path verification, port selection, and selective
repair through the existing bootstrap and provisioning code. Setup and
targeted device repairs use the cooperating per-device lock.

**Result:** The Phase 2 checkpoint passed 200 automated tests.
The Windows host passed tool, dependency, pip consistency, and WHPX
acceleration checks. Discovery selected `emulator-5556`, and the console
verified the repository-managed `PushPrivacy-Audit` AVD directory. The
readiness command verified API 34, Frida connectivity, and listener access.
The existing listener smoke test captured a generated shell notification
under the device lock. This tests the independent listener path.
Commit `df46b5b`.

**Limitations and next task:** Targeted repair execution and reassessment
are covered by mocks. The healthy emulator was reused without forcing a
failure. Fresh-machine provisioning, repair on an unhealthy managed
emulator, and controlled receiver synthetic validation remain pending.

### 2026-12-08: v0.2 runtime development and coding-agent handoff

**Who:** Disha, with AI-assisted implementation.

**Current branch:** feat/runtime-v2

**Stable reference:** v0.1.0

**Current research question:**

What sensitive information crosses the boundary between Android
applications and third-party push notification services, and how
does this relate to users' expectations of privacy?

Our engineering contribution is reproducible, accessible, and
scientifically transparent privacy measurement.

#### Completed foundation

- Preserved the v0.1.0 stable research preview.
- Validated the managed Android emulator setup.
- Completed the controlled synthetic audit workflow.
- Verified standalone HTML report generation.
- Established separate runtime and analysis workstreams.
- Inventoried 21 original experimental runs.
- Selected nine representative original experiments.
- Constructed eleven generated offline development fixtures.
- Added permanent reporting fixture regression tests.
- Confirmed 173 automated tests passing in 2.189 seconds.
- Published the shared development baseline, as reported by Disha.

The generated fixtures are under:

    tests/fixtures/reporting_v2/

They are artificial development data modeled on empirical scenarios.
They must not be included in empirical research results.

#### Fixture inventory

| Fixture | Expected verdict | Measurement quality |
|---|---|---|
| F01 Discord background | Confirmed exposure | Complete within scope |
| F02 Discord foreground | Confirmed exposure | Complete within scope |
| F03 Discord idle | Inconclusive | Inconclusive |
| F04 Controlled plaintext | Confirmed exposure | Complete within scope |
| F05 Controlled encrypted scenario | Confirmed exposure | Complete within scope |
| F06 Controlled ID-only | No exposure observed | Complete within scope |
| F07 Synthetic plaintext | Potential exposure | Complete within scope |
| F08 Synthetic minimal | Potential exposure | Complete within scope |
| F09 Instrumentation failure | Inconclusive | Inconclusive |
| F10 Secondary candidate only | Inconclusive | Inconclusive |
| F11 Partial coverage positive | Confirmed exposure | Partial |

The encrypted fixture uses illustrative opaque values rather than
verified ciphertext. The original empirical experiments remain
separate and private.

#### Parallel ownership

Disha:

- Environment management
- Android installation and compatibility
- Interactive onboarding
- Experiment execution
- Runtime instrumentation
- Collector reliability
- Runtime evidence provenance

Pallak:

- Static analysis
- Evidence correlation
- Field-level interpretation
- Notification observation-window validation
- Metadata analysis
- Reporting and campaign summaries
- Evidence provenance presentation

Shared schema or interface changes require coordination.

#### Phase 2 development completed so far

Step 100:

Implemented auditor/environment.py.

Verified actual discovery output on Disha's Windows machine:

- Python 3.13.14
- Windows AMD64
- JDK 17
- Node and npm detected
- Android SDK detected
- ADB detected
- Emulator executable detected
- Four registered AVDs
- One connected research emulator
- No discovery diagnostics

Registered AVDs:

- FCM-Research
- Medium_Phone_API_37.0
- PeriodPrivacy_API30
- PushPrivacy-Audit

Selected running managed emulator:

    emulator-5556
    PushPrivacy-Audit
    Android API 34
    x86_64

The discovery result establishes a managed-name match, not
authorization to modify arbitrary devices.

Step 101:

Discovery regression tests were provided and Disha reported
completion.

The expected suite size at that point was 191 tests. The actual
test output was not supplied to ChatGPT and should be verified
locally before recording it as a confirmed result.

Step 102:

Host-readiness implementation instructions were provided.

Intended files:

    auditor/host_readiness.py
    tests/test_host_readiness.py

Intended improvements:

- Consistent SDK and ADB resolution
- Explicit-path conflict rejection
- Host tool version compatibility
- Python dependency version checks
- Frida bundle presence
- Android SDK component presence

It is not established whether Step 102 was executed completely.
Inspect local files and git diff before continuing.

Expected test count if all proposed changes were applied: 200.
This is not a confirmed test result.

#### Current task

Continue Phase 2 of ROADMAP_V2.md.

First:

1. Verify the branch and working tree.
2. Inspect actual local implementation.
3. Run the complete regression suite.
4. Verify environment discovery.
5. Determine whether Step 102 is complete.
6. Fix any genuine existing implementation problems.

Then continue with:

- Host-readiness completion
- Device compatibility assessment
- Component-level readiness
- Selective repair planning
- Safe device selection and port allocation
- Integration into the existing audit workflow

Do not restart the project or replace working stable components.

#### Known technical constraints

- Dynamic validation primarily targets Windows x86_64.
- Managed Google APIs Android API 30 and 34 are supported targets.
- Physical phones remain deferred.
- Existing external emulator support requires explicit authorization.
- Existing provisioning scripts should be reused.
- Frida 17.24.3 is pinned in the stable baseline.
- The original setup encountered an unresponsive emulator.
- ADB operations must remain bounded.
- Three moderate npm dependency warnings were previously recorded.
- Do not apply indiscriminate dependency upgrades or npm audit fix
  --force merely to remove warnings.

#### MVP scope

Follow ROADMAP_V2.md for essential acceptance criteria.

Prioritize a reliable, researcher-facing workflow over adding
features that are not necessary for the supported research task.

Use generated evidence for development.

Do not access original private captures or credentials without
specific authorization.

#### Development documents

- AGENTS.md: permanent engineering and safety instructions.
- ROADMAP_V2.md: prioritized work and acceptance criteria.
- PROGRESS.md: verified progress, experimental history, and blockers.

The local coding agent should update this progress log after each
meaningful milestone and continue through unblocked MVP tasks.



### 2026-12-08: v0.2 analysis and reporting (Pallak's workstream)

**Who:** Pallak

**What:** Built the whole v0.2 analysis side from the handover doc (sprints 1 to 4), offline only, on branch `feat/analysis-reporting-v2` (based on Disha's `feat/runtime-v2`).
- **Offline reports:** `python -m auditor.report` rebuilds every report from existing runs. No emulator, SDK, Frida, Firebase or internet needed. It never writes into run folders or changes evidence.
- **Evidence references:** every finding now points to its exact file, line number and field (`auditor/evidence.py`, `auditor/provenance.py`).
- **Notification timing:** notification times (phone clock) are now checked against the run window (laptop clock) using `device_clock_offset_seconds`. Before, notifications had no time check at all.
- **Truncated captures:** these now lower measurement quality instead of being ignored.
- **Diagnostics:** every problem gets a code, a plain explanation, its effect on conclusions and next steps (`auditor/diagnostics.py`). Raw error text stays private.
- **Beyond messages:** a private `experiment_inputs.json` per run lets us test any values (text, dates, numbers, encoded values) for calendar, health and finance apps (`auditor/experiment_inputs.py`, `typed_match.py`, `generalized.py`). Weak matches like dates or numbers only count when something independent backs them up.
- **Metadata:** app-independent metadata verification (`auditor/metadata_verify.py`). The Discord check gives the same results through it.
- **Field classification:** suggestions only (`auditor/field_classifier.py`). Researcher notes are stored outside the evidence.
- **Static analysis:** code locations are kept, and static vs dynamic is compared for any app (`auditor/static_view.py`).
- **Reports:** one shared model (`auditor/report_model.py`) feeds a readable shareable report (`report.html`, `findings.json`) and a private developer report (`developer_report.html`, only with `--private`).
- **Controls:** plaintext, encrypted, ID-only and idle runs are recognized, and reports say if they behaved as expected (`auditor/controls.py`).
- **Research outputs:** SHA-256 manifests with a verify command (`auditor/manifest.py`), campaign reports with CSV/JSON exports (`auditor/campaign.py`), and run-to-run comparisons (`auditor/run_compare.py`).
- **Docs:** `docs/ANALYSIS_V2.md` and a README section.

**Results:**
- 331 automated tests pass (the 165 from v0.1.0, Disha's 8 fixture tests, plus new ones).
- All 11 of Disha's `reporting_v2` fixtures get their expected verdict and quality.
- Six generated fixtures added: confirmed, no marker, malformed lines, missing notification file, calendar app with typed inputs, weak matches only.
- All 51 generated report pages open in headless Chrome with no script errors and no outside requests.
- Script injection test passes: hostile payload strings show as plain text and nothing runs.
- Shareable outputs tested to contain no private values (account IDs, usernames, private inputs, message IDs).
- No shared files changed (`contract.py`, `events.py`, `audit.py`, runtime code). Schema v3 is unchanged.

**Evidence:** Branch `feat/analysis-reporting-v2`, commits `20d2c85` to `2477b6c` (9 commits on top of `ac814a3`). Not pushed yet.

**Decisions (Pallak, 2026-12-08):**
- Disha connects the new reports into the live pipeline (`audit.py`).
- Non-messaging apps use the private `experiment_inputs.json` file. No schema v4 for now.
- Disha adds the optional run.json fields listed under follow-ups.
- Format mismatches go to Disha (see follow-ups).
- Keep the distinctive-value threshold at about 60 bits ("Appointment with Dr. Pancakes" counts as distinctive, "John" doesn't).
- Don't push the branch yet.

**Blockers / follow-ups:**
- **Not tested live yet:** everything has only been tested on generated fixtures. Needs one live run from Disha.
- *(Disha)* Wire `python -m auditor.report` outputs into `audit.py` so live runs produce the new reports.
- *(Disha)* Optional run.json fields (the analysis already reads them if present):
  - `control_type`
  - `device_notification_window` for live runs (synthetic runs already have it)
  - `app_name`
  - `auditor_version` / `git_commit`
  - a setup diagnostics file for runs that fail before a run folder exists
- *(Disha)* Format mismatches in the `reporting_v2` fixtures:
  - The real listener writes `notificationKey`, but the fixtures use `notification_key`.
  - Static fixtures store `found_in` as a list, but `analyzer.py` writes a string. The analysis accepts both for now.
  - Pick one standard for each.
- *(Disha)* Fixture gaps: all fixtures use a clock offset of 0, and none has a notification before or after the run window. Please add one with a non-zero offset.
- Static analysis still covers only the base APK.

### 2026-12-08: v0.1.0 release candidate validated

**Who:** Disha

**What:**
- Added standalone HTML reporting for unified audits.
- Added bounded ADB startup commands and offline-device detection.
- Normalized emulator console output while preserving identity checks.
- Increased storage inspection timeout for slower initialization.
- Recovered an unresponsive managed emulator without intentionally
  wiping its AVD.
- Completed automatic environment preparation and the final
  APK-based synthetic audit.

**Results:**
- 165 automated tests passed.
- Frida binary integrity and version verified.
- Independent notification listener smoke test passed.
- Five static candidate keys identified.
- Installed APK identity verified.
- Synthetic body propagated into notification text.
- Synthetic sender propagated into notification title.
- Verdict: Potential exposure.
- Measurement quality: complete_within_scope.
- Standalone HTML report generated.
- Audit exit code: 0.

**Evidence:** Local experiment 20261209T001858Z_8aca80629f
(December 8 local time; run identifier uses UTC).

**Release scope:** Managed Windows Android emulator, static/live/synthetic
audit modes, generalized marker correlation, JSON/Markdown/HTML reports.

**Next:** Pallak's independent fresh-machine validation, followed by
broader application support and compatibility improvements.

**Limitations:** Emulator startup can require manual recovery.
Physical phone and external emulator support are deferred.
The clean-machine device pipeline has not yet been independently
validated.


> Dates below are when each step was confirmed done. Fix any date that's off.

### 2026-12-07: Evaluation results and bring-your-own-APK development

**Who:** Disha (implementation and evaluation), Pallak (independent test-suite reproduction, documentation and presentation)

## Presentation-ready project summary

### Research objective

Reduce the manual effort required to investigate privacy exposure
in Android push notifications while making experiments reproducible
and distinguishing failed measurements from genuine privacy findings.

Our tool combines static APK analysis, runtime FCM instrumentation,
Android notification observation, controlled experimental markers,
and automated evidence evaluation.

### System architecture

```text
                       Android APK
                            |
                     Static analyzer
                            |
                Package, handlers, candidate keys
                            |
              Automated research environment
                            |
                   Controlled experiment
                      /            \
             Frida FCM hooks     Notification listener
                      \            /
                       Evidence collection
                            |
                   Correlation and matching
                            |
                 Privacy findings and reports
```

### Implemented components

| Component | Function | Status |
|---|---|---|
| Static analyzer | Identify FCM handlers, candidate payload keys, crypto and network indicators | Validated |
| Managed Android environment | Automatically provision SDK, AVD, Frida and notification listener | Validated on Disha's Windows host |
| Primary Frida hook | Capture inbound Firebase SDK intent extras | Validated |
| Secondary Frida hook | Observe candidate Bundle contents for cross-checking | Validated |
| Notification listener | Record Android notification posting and removal callbacks | Validated |
| Evidence correlation | Match controlled messages to observed payloads | Validated |
| APK fingerprinting | Associate static and dynamic evidence with APK identity | Validated |
| App-state monitoring | Sample foreground/background state during experiments | Validated |
| Synthetic injection | Invoke controlled receiver locally without real FCM delivery | Validated |
| Regression comparison | Compare observed sensitive data flows | Synthetic differential validated |
| Unified CLI | Combine static analysis, collection and reporting | Validated before locking refactor |
| Experiment locking | Prevent cooperating audit processes from sharing a device simultaneously | Unit-tested |
| General third-party correlation | Extend exact-marker matching beyond Discord | Unit-tested locally |
| Human-readable messages | Generate recognizable test messages with unique IDs | Unit-tested locally |
| Automatic emulator recovery | Prepare an unavailable managed emulator during audit | Partially validated |
| Physical phone support | Use authorized rooted research phones | Planned |
| Existing external emulator support | Reuse compatible researcher-owned emulators | Planned |
| HTML evidence report | Present readable values and notification previews | Planned |

### Controlled receiver: live FCM experiments

The controlled receiver implements three notification strategies,
allowing us to evaluate whether the tool distinguishes different
representations of sensitive information.

| Strategy | Body observed in FCM payload | Sender observed in FCM payload | Interpretation |
|---|---|---|---|
| Plaintext / leaky | Yes | Yes | Confirmed exposure |
| Encrypted body | No plaintext marker observed | Yes | Sender exposure confirmed; body marker observed in notification |
| ID-only / push-to-sync | Omitted by design | Omitted by design | No exposure observed within controlled scope |

The encrypted experiment used AES-GCM before sending the message
through Firebase. The receiver subsequently displayed the body.
Absence of a plaintext marker alone is not proof of encryption
in an arbitrary application.

The push-to-sync receiver simulates an ID-only notification strategy;
it does not implement a complete production message-fetching backend.

One controlled experiment failed during Frida attachment. This was
retained as an inconclusive measurement rather than discarded or
classified as privacy protection.

### Real-world application: Discord replication

Application version: 351.11 Stable.

| Experiment | Requested/observed state | Result |
|---|---|---|
| Private DM | Verified background | Confirmed body exposure |
| Private DM | Verified foreground | Confirmed body exposure |
| Private DM repetition | Mixed state / unverified | Confirmed body exposure |
| Private DM repetition | Verified background | Confirmed body exposure |
| Idle control | Verified background | Inconclusive; no correlated payload |

All four deliberately triggered Discord trials exposed the planted
message in the monitored FCM SDK payload.

The message appeared in the following payload fields:

- message
- message_content

In one background experiment, five additional metadata fields were
independently matched against researcher-supplied expected values:

| Field | Verified meaning |
|---|---|
| user_username | Sender display name |
| user_id | Sender identifier |
| receiving_user_id | Recipient identifier |
| channel_id | Conversation identifier |
| message_id | Message identifier |

Despite its name, user_username contained the sender display name
in the validated experiment, not the account username.

The primary SDK hook and secondary Bundle hook agreed on the
22 captured extras in that background experiment.

These results demonstrate exposure at the observed Firebase SDK
boundary. They do not establish Google retention practices or
the application's complete end-to-end encryption properties.

### Static versus dynamic analysis

Discord static analysis was compared against the corresponding
installed application build and its captured live payload.

| Metric | Result |
|---|---:|
| Static candidate keys | 74 |
| Observed dynamic extras | 22 |
| Reserved Firebase keys | 6 |
| Non-reserved observed keys | 16 |
| Static/dynamic key overlap | 15 |
| Dynamic-only non-reserved keys | 1 |
| Experiment-specific observed-key recall | 93.75% |
| Confirmed sensitive fields | 7 |
| Confirmed sensitive fields identified statically | 7/7 |

The 93.75% figure is calculated as 15/16. It describes observed-key
recall for this specific experiment, not general analyzer accuracy.
Static candidates that were not observed are not automatically
false positives, because other notification scenarios may use them.

### Synthetic differential testing

Synthetic mode injects a constructed payload into our controlled
receiver's Firebase handler without sending a real Firebase message.

| Sensitive input | Plaintext variant | Minimal variant |
|---|---|---|
| Message body | Observed in notification text | Omitted by design |
| Sender | Observed in notification title | Observed in notification title |

Both variants used the same application build. Comparing the
resulting field-level flows correctly identified the removal of
body propagation while retaining sender propagation.

This demonstrates the differential comparison mechanism.
Cross-version regression testing on independently built application
versions remains future validation work.

Synthetic results are classified as potential exposure, not
confirmed real FCM exposure.

### Selected evaluation matrix

A consolidated snapshot of 13 selected experiments was evaluated.

| Finding | Number of experiments |
|---|---:|
| Confirmed exposure | 7 |
| Potential exposure | 2 |
| No exposure observed | 1 |
| Inconclusive | 3 |
| Total | 13 |

This is a selected experimental matrix involving controlled tests
and Discord, not 13 distinct applications or a representative
survey of application privacy.

Failed attachment, unsuccessful correlation and invalid measurement
timing are explicitly represented in the inconclusive category.

Subsequent unified-CLI demonstration runs are separate from this
snapshot and are not included in these counts.

### Automated environment and unified tool

The managed research emulator defaults to:

- Android 14 / API 34
- Google APIs x86_64 image
- Pixel 5 hardware profile
- 4 GB RAM, four CPU cores and 8 GB configured storage
- Root-capable ADB
- Frida 17.24.3
- Independent Android notification listener

The setup command provisions the environment, checks the Frida
archive checksum, builds instrumentation agents, installs the
listener and performs a notification capture smoke test.

All three unified audit modes were demonstrated on the newly
provisioned emulator:

1. Static analysis of the controlled receiver: five candidate keys.
2. Synthetic plaintext experiment: body and sender propagation.
3. Live controlled FCM experiment: confirmed exposure with verified
   background application state.
4. Synthetic minimal experiment through audit.ps1: sender
   propagation without body propagation.

The dynamic demonstrations generated JSON and Markdown reports
automatically and completed with exit code zero.

The application fingerprint was verified against the static
analysis in these unified experiments.

### Reproducibility and testing

| Milestone | Result |
|---|---|
| Initial integrated automated test suite | 151 passing |
| After experiment locking | 158 passing |
| Independent fresh-copy test-suite reproduction by Pallak | 158 passing |
| Dec 7 generalized correlation and readable markers | 162 passing locally |

The independent test-suite reproduction is distinct from full
independent reproduction of the Android device experiments.

The tool also retains negative and failed observations, separates
live from synthetic evidence, and distinguishes experiment quality
from privacy findings.

### December 7 development updates

Current development branch: feat/bring-your-own-apk.

Changes implemented locally:

- Generalized conservative exact-body-marker correlation beyond Discord.
- Introduced readable synthetic research messages with unique audit IDs.
- Preserved compatibility with historical marker formats.
- Increased the default live observation window to 120 seconds.
- Added automatic managed-emulator readiness checks and recovery.

Example of the new message format:

    The purple penguin stole my pancakes. [AUDIT-BODY-1234567890ABCDEF]

The 162-test suite passed.

Automatic recovery detected an offline emulator, reused its existing
AVD, started Android and verified root, ABI, API and Google Play
services. Frida provisioning then timed out during an on-device
checksum operation. Increasing the timeout and retesting recovery
is the current follow-up.

These local implementation changes are not yet part of the merged
release on main.

### Limitations and remaining work

- Support additional compatible researcher-owned emulators.
- Support explicitly authorized, already-rooted physical phones.
- Produce human-readable HTML reports with actual planted values,
  observed fields, notification previews and measurement limitations.
- Validate generalized correlation against additional real APKs.
- Retest dynamic auditing after introducing shared experiment locking.
- Complete independent device-environment reproduction.
- Review dependency warnings and automate CI validation.
- Live experiments still require a manual trigger unless a working
  automation scenario is supplied.
- Synthetic injection is currently restricted to our controlled receiver.
- Static analysis is heuristic and currently analyzes the base APK.
- Notification callbacks do not prove lock-screen visibility.
- Missing markers do not establish confidentiality.

### Evidence and repository status

- Unified implementation: PR #2, merged into main.
- Pallak's documentation and reproducibility changes: PR #3,
  merged into main.
- Integrated tool checkpoint: commit 3eb01c4.
- Environment provisioning checkpoint: commit a5926509.
- Consolidated reporting checkpoint: commit 8c0f0cc.
- Detailed experimental evidence and APKs are retained locally.

No raw notifications, real account identifiers, Firebase tokens,
credentials or APK binaries are published in this documentation.

---

### 2026-12-06: README + reproducibility check
**Who:** Pallak
**What:**
- Checked Disha's branch from a fresh copy: all 158 automated tests pass after just `pip install -r requirements.txt`.
- Added a top-level `README.md`: static mode on any laptop, live and synthetic modes on Windows, and limits.
- Removed a hardcoded path to Disha's laptop from `synthetic_smoke.py`.

**Result:** Static mode runs anywhere. Live and synthetic modes are Windows only for now (setup scripts are PowerShell). Mac is not supported yet for device modes.
**Evidence:** `README.md`, branch `pallak/readme-repro`
**Blockers / follow-ups:** Clean-copy reproduction (see Next Steps).

### 2026-12-06: Unified auditor tool
**Who:** Disha
**What:**
- One-command setup (`setup.ps1`): Android SDK, rooted emulator, frida-server and notification listener, all automatic.
- One entry point (`auditor.audit` / `audit.ps1`) with three modes: static, live and synthetic.
- Capture of both the push inside the app (Frida) and the notification shown on screen (listener), with checks for gaps in coverage.
- Merged Pallak's static analyzer and matcher; added static vs live comparison, combined reports and private-data redaction.
- Ready-made test setups for our test app (leaky, encrypted, sync) and Discord (DM foreground/background, idle).

**Result:** Researcher-facing tool working end to end on Disha's laptop.
**Evidence:** branch `feat/automated-fcm-collector` (commits `a1191f8` to `3eb01c4`)

### 2026-12-05: Static analyzer + matcher
**Who:** Pallak
**What:**
- `analyzer.py`: reads an APK and lists the notification fields the app could use.
- `matcher.py`: compares a captured run against those fields and labels exposure.
- Ran static analysis on Discord and our test app, plus one match on a Dec 2 test run.

**Result:** Analysis side of the tool done.
**Evidence:** branch `pallak/analysis` (commit `d267beb`)

### 2026-12-02: Final-week plan
**Who:** Pallak, Disha
**What:**
- Final deliverable: an automated notification security auditor. Given an APK, it reports data exposure.
- Two device modes: live FCM capture and account-free synthetic push injection, checked against each other on our test app and Discord.
- Dropped health apps (notifications are hard to trigger); screening uses apps from the Samarin study instead.
- Split: Disha owns device setup and data collection; Pallak owns static analysis, matching and reports.

**Result:** Plan locked for Dec 7.

### 2026-11-04: Health/wellness app dataset plan + APK sourcing
**Who:** Pallak, Disha
**What:**
- Planned the health/wellness app dataset built with [google-play-scraper](https://pypi.org/project/google-play-scraper/):
  - 9 search groups
  - Filter: 1M+ installs, privacy-related words in the app description
  - Target: 50 to 100 apps
- Planned the narrowing pipeline:
  1. Check for FCM use through [Exodus Privacy](https://reports.exodus-privacy.eu.org/) reports (looking for the `RECEIVE` and `C2D_MESSAGE` permissions)
  2. Confirm in decompiled code with [jadx](https://github.com/skylot/jadx)
  3. Run the remaining apps under [Frida](https://frida.re/) on the emulator
- Switched APK sourcing to [APKMirror](https://www.apkmirror.com/) (used it for Discord) since `apkeep` kept throwing warnings.

**Result:** Pipeline agreed on. Discord APK downloaded.
**Evidence:** TBD (add scraper script / dataset CSV once committed)
**Blockers / follow-ups:** Run the scraper and produce the first app list.

### 2026-11-02: Emulator setup confirmed + app testing order decided
**Who:** Disha, Pallak
**What:**
- Confirmed Disha's emulator setup: Pixel 5 profile, x86_64, Android 14 (API 34), running on her Dell Latitude 5450.
- Decided to sideload apps as APKs (no Play Store on the emulator).
- Testing order:
  1. Messaging apps from the Samarin et al. paper, starting with **Discord**, receiving messages sent from Pallak's iPhone
  2. Then health/wellness apps

**Result:** Setup locked in.
**Evidence:** TBD
**Blockers / follow-ups:** Install Discord APK and capture its first FCM payload.

### 2026-10-28: GitHub repo created + Frida interception working
**Who:** Pallak, Disha
**What:**
- Pallak created the private repo `pallakk/push-notification-audit` and pushed the push sender script (`send.py`).
- Firebase key kept out of the repo.
- Disha given repo access and owner access on the Firebase project.
- Disha set up Frida on her Pixel 5 emulator and got the hook running.

**Result:** Notifications sent from `send.py` are being **successfully intercepted** by the Frida hook on the emulator. This proves we can capture FCM payloads before the app handles them.
**Evidence:** `send.py` in repo; TBD (add Frida script + sample captured payload)
**Blockers / follow-ups:** Start looking at health apps to recreate the Samarin experiment on.

### 2026-10-16: Firebase project + receiver app prototype
**Who:** Pallak, Disha
**What:**
- Set up Firebase project `dp-push-test1` for sending test pushes through [Firebase Cloud Messaging (FCM)](https://firebase.google.com/docs/cloud-messaging).
- Built a test receiver app and ran it on an Android emulator.
- Built the sender side that pushes notifications to the test app.

**Result:** First working end-to-end loop: our sender → FCM → our test app on the emulator. This is our first try at redoing the Samarin FCM experiment on Android.
**Evidence:** TBD
**Blockers / follow-ups:** Get interception working (done 10/28).

### 2026-10-14: Project pitch / presentation
**Who:** Pallak, Disha
**What:**
- Presented "Making Android Push Notification Privacy Audits Reproducible."
- Covered: how FCM delivers pushes, detailed vs minimal payloads, the Samarin et al. (2024) finding (11/20 apps exposed personal info, 4/20 exposed message contents), our proposed experiment runner, evaluation plan, and timeline.

**Result:** Direction set: build a tool that makes FCM privacy experiments repeatable and honest about failed measurements.
**Evidence:** `Project presentation.pdf`
**Blockers / follow-ups:** Start Android setup and prove payload capture.

### 2026-10-11: Direction narrowed to FCM transit layer
**Who:** Pallak, Disha
**What:**
- Decided the technical focus is the **transit layer** (FCM delivery), not third-party push platforms.
- Weighed three options: (1) a non-messaging app niche, (2) a system built on the Samarin method for messaging apps, (3) repeating Samarin on iOS.
- Started filling out the course proposal template (problem statement, related work, contribution, plan) and preparing to defend threat-model assumptions.

**Result:** Landed on a reproducible Android audit system, with health/wellness apps as the "greater good" angle.
**Evidence:** Proposal doc (TBD link)

### 2026-10-07: Push notification idea picked
**Who:** Pallak, Disha
**What:** Pitched "Beyond E2EE: What Happens After the Message Arrives," combining push notification payload privacy testing with AI privacy auditing.
**Result:** Push notification project picked as our semester project.

---

## Next Steps

### v0.2 (after 2026-12-08)
- [ ] **Wire new reports into `audit.py`.** *(Disha)*
- [ ] **Add optional run.json fields:** `control_type`, live `device_notification_window`, `app_name`, `auditor_version`/`git_commit`. *(Disha)*
- [ ] **Standardize** `notificationKey` vs `notification_key` and `found_in` as a string vs a list. *(Disha)*
- [ ] **One live run** checked with `python -m auditor.report --private`. *(Disha runs it, Pallak reviews it)*
- [ ] **Push `feat/analysis-reporting-v2`** once reviewed. *(Pallak)*

### Final night (Dec 6 to Dec 7)
- [x] **Merge:** Unified auditor PR #2 and documentation PR #3 into main.
- [ ] **Static reproduction on a Mac:** fresh clone, follow only the README, run static mode on the Discord APK. *(Pallak)*
- [ ] **Device reproduction:** fresh clone into a new folder, follow only the README, run one synthetic test and one live Discord test. *(Disha)*
- [ ] **Tick the acceptance checklist** in `docs/DEVICE_PIPELINE.md` for what we actually verified.
- [ ] **Documentation + demo** ready by **December 7**.

### Future work
- Mac/Linux support for live and synthetic modes.
- Maestro flows so live tests don't need a message sent by hand.

### Minimum success
A second researcher can repeat a test using our tool and docs and get the same result.

---

## Key References

- Samarin et al. (PETS 2024), FCM leaks in 20 secure messaging apps: `The medium is the Message.pdf` (in project files)
- Neteler et al., mixed-methods push notification study: `You_Received_100000_From_Johnny...pdf` (in project files)
- [Firebase Cloud Messaging docs](https://firebase.google.com/docs/cloud-messaging)
- [Frida](https://frida.re/) · [Maestro](https://maestro.mobile.dev/) · [jadx](https://github.com/skylot/jadx) · [Exodus Privacy](https://reports.exodus-privacy.eu.org/) · [google-play-scraper](https://pypi.org/project/google-play-scraper/)

---

## Notes & Questions

> Leave messages for each other here. Newest at the top.

- **2026-12-08, Pallak:** Disha, the v0.2 analysis side is done on `feat/analysis-reporting-v2` (on top of your fixtures branch). I need four things from you:
  1. Wire the new reports into `audit.py`.
  2. Add the optional run.json fields (`control_type`, `device_notification_window` for live runs, `app_name`, `auditor_version`/`git_commit`).
  3. Pick a standard for `notificationKey` vs `notification_key` and for `found_in` as a string vs a list.
  4. Do one live run so we can test it on real evidence.

  Details are in the 2026-12-08 v0.2 log entry and `docs/ANALYSIS_V2.md`.

- **2026-11-16, Pallak:** Created this file. Disha, please check the dates and fill in the evidence links (Frida script, payload samples) where it says TBD.
