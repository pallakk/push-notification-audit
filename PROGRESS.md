# Progress Report: Push Notification Privacy Audit

**Project:** Making Android Push Notification Privacy Audits Reproducible
**Course:** EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026
**Team:** Pallak Dhabalia (`pallakk`), Disha Saxena
**Final deadline:** December 7, 2026

> **Research question:** Can we reduce the effort it takes to study FCM data without hiding failed measurements?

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
