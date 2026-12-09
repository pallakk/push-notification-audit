# Push Notification Privacy Auditor

> **Testing v0.2?** Follow the quick start below to clone `feat/runtime-v2`. This page documents that development branch. For the stable preview, use the README at the `v0.1.0` tag.

What sensitive information crosses the boundary between Android apps and third-party push notification services, and how does that relate to what users expect to be private? This research tool helps investigators answer the first part through repeatable, documented experiments. Relating an observed disclosure to user expectations requires separate evidence about those expectations.

Developed by Disha Saxena and Pallak Dhabalia for the University of Michigan course EECS 498/598, Systems for Greater Good.

| Version | Status |
| --- | --- |
| [v0.1.0](https://github.com/pallakk/push-notification-audit/tree/v0.1.0) | Stable research preview. Follow the README at that tag for the original workflow. |
| [feat/runtime-v2](https://github.com/pallakk/push-notification-audit/tree/feat/runtime-v2) | Integrated v0.2 development branch. The commands below apply to this branch. Fresh Windows setup and end-to-end device validation of the integrated version are still pending. |

## What it measures

The auditor combines APK inspection, instrumented Android experiments, and offline evidence analysis. It links field-level findings to the underlying records, records collection failures and scope, and distinguishes the privacy finding from the quality of the measurement. Researchers can compare runs, retain inconclusive results, and aggregate experiments across apps.

```mermaid
flowchart LR
    APK[Android APK] --> Static[Static candidate fields]
    Live[Genuine FCM delivery] --> SDK[Application-side Firebase SDK hook]
    SDK --> App[Android app]
    Synthetic[Local controlled input] --> App
    App --> Listener[Android notification listener]
    Static --> Report[Evidence analysis and reports]
    SDK --> Report
    Listener --> Report
```

- **Static inspection** identifies Firebase handler classes and candidate payload keys in the base APK. A candidate field is a hypothesis about what the app might process.
- **Live collection** observes supported inbound intents at the Firebase Messaging SDK boundary in the app's main process. The secondary Bundle hook records candidates whose FCM origin is unverified.
- **Synthetic testing** invokes the controlled receiver locally to compare how constructed inputs propagate. It exercises the receiver without genuine FCM delivery.
- **Notification collection** records Android callbacks for the selected package during an active run. Callbacks can include updates to existing notifications. Preview cards reconstruct captured fields. They provide no direct measurement of what appeared on a lock screen.

The SDK hook provides application-side evidence. Network traffic, provider retention, and backend processing are outside its observation boundary.

## Supported environments

| Workflow | Requirements |
| --- | --- |
| Static analysis of a local APK | Windows, macOS, or Linux with Python 3.11 or later and the pinned Python requirements. An emulator is unnecessary. |
| Live or synthetic audit | Windows x86_64 with PowerShell, Python 3.13 x64, JDK 17, Node.js 22 or later with npm, and a hardware-accelerated Android emulator. Use a repository-managed Google APIs x86_64 image for API 34 or API 30 and matching Frida client and server versions. |
| Offline analysis of saved evidence | Python. The report command runs without an Android SDK, emulator, Frida session, Firebase credentials, or network access. |

Dynamic setup needs internet access for dependency downloads, space for the SDK and emulator, and permission to install the host prerequisites if they are missing. Git is needed to clone the repository.

## Quick start

Clone the v0.2 development branch.

```text
git clone --branch feat/runtime-v2 https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
```

**Try reporting with generated data.** From the repository root, use Python 3.11 or later:

```text
python -m auditor.report --run tests/fixtures/reporting_v2/F01_discord_background --static tests/fixtures/reporting_v2/F01_discord_background/static.json --out reports/fixture-demo
```

Open `reports/fixture-demo/report.html`. The fixture is artificial and does not represent a new Discord experiment.

**Prepare a Windows emulator.** Run this from PowerShell for live or synthetic work:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites
```

Review installation and SDK license prompts. Setup prepares the repository Python environment, Android SDK, managed API 34 emulator, matching Frida server, and independent notification listener. A successful setup prints `[PASS] ENVIRONMENT READY`. To prepare an API 30 environment, pass `-Api 30` and use a distinct `-Name` if the default AVD already exists.

## Audit workflows

### Static analysis

Create a virtual environment and install the pinned requirements. Use these commands on Windows.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m auditor.audit --apk C:\path\to\app.apk --mode static
```

Use these commands on macOS or Linux.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m auditor.audit --apk /path/to/app.apk --mode static
```

Read `static.json` or `audit_report.html` in the printed output directory. A legitimate single APK is enough. Use a trusted source and confirm that you have permission to inspect it.

### Live notification experiment

On a prepared Windows host, supply a single APK or use an already installed package. For example, the bundled Discord scenario uses a background observation window:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Package com.discord -Mode live -Config .\scenarios\discord-dm-background.json
```

To install an authorized single APK and use a manual scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\app.apk -Mode live -State background -ObserveSeconds 120
```

1. Complete onboarding with an authorized test account. Check app and Android notification settings, then confirm readiness in the terminal.
2. Wait for the collector readiness checks and the instruction to trigger the scenario.
3. Trigger the notification within the observation window. For messaging experiments, send the exact generated test value from a separate authorized account or device. Keep the receiver in the requested app state.

A config file supplies its own observation settings. It must name the app being audited. The normal workflow uses a manual trigger. The runner can also invoke a configured Maestro flow when the researcher provides a compatible flow and executable. Android notification permission does not verify FCM registration or successful delivery.

### Controlled synthetic experiment

Use the authorized controlled receiver APK for `com.sfgg.pushtest`. An existing receiver build can run the synthetic workflow without a Firebase sender or service-account credential. Preparing a receiver build requires the project's private Firebase configuration.

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant plaintext
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant minimal
```

The plaintext variant injects a body and sender. The minimal variant omits the body and retains the sender, so the two runs can be compared for differences in notification propagation. Synthetic mode is specific to the controlled receiver.

## Environment management and troubleshooting

From PowerShell on a prepared host:

```powershell
.\.venv\Scripts\python.exe -m auditor.host_readiness --check-pip --check-acceleration
.\.venv\Scripts\python.exe -m auditor.environment
.\.venv\Scripts\python.exe -m auditor.device_readiness --device emulator-5556 --name PushPrivacy-Audit
```

Use the serial returned by discovery. Discovery inventories devices. Before repair, the auditor checks the managed AVD name and its data directory. With ADB available, the audit can reuse a uniquely identified running AVD or choose a free port pair. Use `-Port` for explicit selection, `-Name` for a named managed AVD, and `-SdkRoot` for a non-default SDK. Use `-NoAutoSetup` to require an already prepared environment. `-Headless` applies when starting a new emulator instance.

| Issue | Action |
| --- | --- |
| Emulator offline or identity ambiguous | Inspect discovery output. Confirm the dedicated AVD and its serial. If the dedicated emulator is frozen, close only that emulator and rerun the audit. |
| Frida stopped or listener notification access disabled | With auto-setup enabled, the audit can repair those components on the verified managed emulator. A missing listener installation requires setup. |
| APK rejected or a different build is installed | Check the reported SDK, ABI, split requirements, and package identity. Reuse the intended installed package with `-Package` when appropriate. The audit refuses to replace a different installed build automatically. |
| Listener enabled but no notification observed | Use the run's readiness, heartbeat, and timing diagnostics. Check the app's notification settings and how the scenario was triggered. |
| Device lock exists | Check whether a run or setup still owns the device. Clear a stale lock only after confirming the experiment is no longer active. |

See [Device pipeline](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/docs/DEVICE_PIPELINE.md) for component checks, clock sources, and evidence recovery.

## Sensitive data beyond messaging apps

A calendar reminder, health notification, or financial alert can carry sensitive fields even if the app has no message screen. Design an authorized test action with distinctive fictional values, record what was entered, and use a private `experiment_inputs.json` or YAML file to describe the fields for offline analysis. Provide it with `--inputs` or place it in the run folder under the documented name. Keep it separate from the evidence when you want to preserve a frozen archive.

The analysis supports text, dates, numbers, and structured values. Common dates, numbers, and short strings can match by chance. The evaluator requires a supported corroborating basis, such as a researcher-specified payload field or a distinctive value in the same payload, before promoting a weak match. Candidate fields, researcher annotations, and independently verified metadata have different evidentiary roles. See the [input schema and matching rules](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/docs/ANALYSIS_V2.md#experiment-inputs-private-analysis-side). These workflows are exercised by generated fixtures. Empirical validation outside messaging remains limited.

## Reports and evidence

| Location | Contents |
| --- | --- |
| `results/unified/<run_id>/` | Dynamic audits with usable run evidence write `report.html`, `findings.json`, and `manifest.json`. The legacy `audit_report.html` and `audit_summary.json` / `audit_summary.md` remain available. Static analysis writes `static.json` and the legacy summary reports. |
| `runs/<run_id>/` | Private run metadata, SDK events, Android callbacks, and applicable trigger or injection receipts. Synthetic runs use `synthetic_events.jsonl`. |
| Offline report output directory | The same report formats, an evidence inventory, and optional private inspection output. |

A **confirmed exposure** requires a correlated observation at the monitored live SDK boundary. **Potential exposure** can describe sensitive synthetic input observed propagating to a notification. **No exposure observed** is reserved for a sufficiently validated controlled experiment within its scope. An **inconclusive** finding indicates insufficient evidence for a privacy conclusion.

Measurement quality is reported separately. A verified positive can survive a coverage gap. Read the finding together with source references, clocks, app identity, and diagnostics. Older callbacks whose timing cannot be verified remain available as unchecked references and are excluded from in-window counts and reconstructed previews. A checksum manifest helps verify evidence integrity. It does not establish how the evidence was acquired.

## Offline analysis, comparisons, and campaigns

Replace the example run and output names with your own. Use an output directory separate from evidence and static inputs.

```text
python -m auditor.report --run runs/example-run --static results/unified/example-run/static.json --out reports/example
python -m auditor.report --run runs/example-run --inputs inputs.yaml --out reports/typed-example
python -m auditor.report --compare runs/baseline-run runs/candidate-run --out reports/comparison
python -m auditor.report --campaign campaign.json --out reports/campaign
python -m auditor.manifest verify reports/example/manifest.json runs/example-run --static results/unified/example-run/static.json
```

Repeat `--run` for a multi-run report. Comparisons show field-level changes between two saved runs. A [campaign manifest](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/docs/ANALYSIS_V2.md#campaign-file) lists experiments and can record untested apps and reasons. Campaign output includes HTML, JSON, and CSV, with denominators for both attempted and successfully measured apps. Campaigns analyze saved evidence.

Add `--private` to a report command to generate the developer inspector and private manifest. Store those outputs with the original evidence.

## Validation and historical findings

**v0.2 development.** The integrated branch passed 365 automated tests, including the browser check and eleven reporting regression fixtures. The unified reporting path was exercised with a mocked device and generated live evidence. On the managed API 34 emulator, a shell notification verified listener capture, and a targeted repair restarted a deliberately stopped Frida server and confirmed connectivity. These checks validate individual components. A fresh Windows setup and live and controlled end-to-end runs of the integrated version remain pending.

**Historical experiments.** The v0.1.0 preview passed 165 automated tests and completed a controlled synthetic audit on the managed emulator. Earlier controlled and Discord experiments produced the following observations:

| Experiment | Observation |
| --- | --- |
| Controlled plaintext FCM | Body and sender were observed at the SDK boundary. |
| Controlled encrypted-body FCM | Sender was exposed. The body marker was absent from the captured SDK payload and observed in an Android notification. |
| Controlled ID-only FCM | Sensitive markers were omitted by design in the tested control. |
| Discord private messages | Body exposure was confirmed in four triggered trials. Five metadata fields were independently validated in one trial. Static analysis identified 15 of 16 non-reserved observed keys in the selected comparison. |
| Controlled synthetic differential | The body appeared in the plaintext variant and disappeared in the minimal variant. Sender propagation remained observable. |

The static overlap is specific to the observed keys in that comparison. The selected historical 13-run snapshot contained seven confirmed, two potential, one scoped no-exposure-observed, and three inconclusive findings. Those counts are experiment runs. Generated fixtures contribute no empirical observations. See [PROGRESS.md](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/PROGRESS.md) for the experimental context and validation history.

## Limitations and privacy precautions

- Dynamic audits target managed Windows Android emulators. Physical phones, arbitrary existing AVDs, and automatic split-APK installation are outside the supported workflow. An already installed split package can be selected by name, with static inspection limited to its base APK.
- Coverage depends on the app reaching a monitored Firebase entry point and on collector readiness, process lifetime, and the trigger. Reattachment can leave a gap. Results describe the tested run and do not establish broader app coverage or user expectations.
- Marker absence can result from omitted input, unobserved delivery, or incomplete measurement. It supplies no independent proof of encryption or privacy protection.
- Use authorized apps and test accounts with fictional inputs. Protect raw captures, APKs, private inputs, private reports, and Firebase credentials. Keep them out of Git and review the readable report and exports before sharing. Redaction does not guarantee anonymity.

## Repository guide

| Path | Purpose |
| --- | --- |
| `setup.ps1`, `audit.ps1`, `scripts/` | Windows setup, environment management, and unified audit entry point |
| `analyzer.py`, `auditor/`, `matcher.py` | Static analysis, experiment execution, correlation, and reports |
| `frida/agents/`, `notification-listener/` | SDK instrumentation and independent Android listener |
| `scenarios/`, `tests/fixtures/` | Example scenarios and generated regression data |
| [Device pipeline](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/docs/DEVICE_PIPELINE.md), [Analysis and reporting](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/docs/ANALYSIS_V2.md), [Progress log](https://github.com/pallakk/push-notification-audit/blob/feat/runtime-v2/PROGRESS.md) | Runtime details, evidence formats, and validation history |
