# Push Notification Privacy Auditor

What sensitive information crosses the boundary between Android apps and third-party push notification services, and how does that relate to what users expect to be private? This research tool helps investigators answer the first part through repeatable, documented experiments. Relating an observed disclosure to user expectations requires separate evidence about those expectations.

Developed by Disha Saxena and Pallak Dhabalia for the University of Michigan course EECS 498/598, Systems for Greater Good.

| Version | Status |
| --- | --- |
| [v0.1.0](https://github.com/pallakk/push-notification-audit/tree/v0.1.0) | Stable research preview. Follow the README at that tag for the original workflow. |
| [feat/runtime-v2](https://github.com/pallakk/push-notification-audit/tree/feat/runtime-v2) | Integrated v0.2 development branch. The commands below apply to this branch. Clean-checkout provisioning succeeded on a prepared Windows host. Independent setup and complete live and synthetic device runs remain pending. |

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
| Live or synthetic audit on a managed emulator | Windows x86_64 with PowerShell, Python 3.13 x64, JDK 17, Node.js 22 or later with npm, and a hardware-accelerated Android emulator. Use a repository-managed Google APIs x86_64 image for API 34 or API 30 and matching Frida client and server versions. |
| Live audit on a rooted research phone | The Windows host tools, an explicitly authorized ARM64 USB device, existing root, and the audit Frida and listener components. The workflow has mocked validation. |
| Offline analysis of saved evidence | Python. The report command runs without an Android SDK, emulator, Frida session, Firebase credentials, or network access. |

Dynamic setup needs internet access for dependency downloads, space for the SDK and emulator, and permission to install the host prerequisites if they are missing. Git is needed to clone the repository.

## Quick start

Clone the v0.2 development branch.

```text
git clone --branch feat/runtime-v2 https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
```

**Prepare the Windows host.** Run this from PowerShell for live or synthetic work.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -HostOnly -InstallPrerequisites
```

Review installation and SDK license prompts. Host-only setup prepares the Python environment, builds the Frida agents, and installs Android SDK tooling. It prints `[PASS] HOST READY` without creating or starting an emulator. To prepare a default managed emulator ahead of an audit, run the same command with `-InstallPrerequisites` and omit `-HostOnly`. Full setup prints `[PASS] ENVIRONMENT READY`.

**Run an audit and open the report.** Supply an authorized single APK.

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\app.apk
```

The audit first analyzes and fingerprints the APK and writes `static_report.html`. It then checks declared compatibility, prefers an existing compatible managed emulator, and starts or repairs it as needed. It provisions a new environment only when needed. Follow onboarding and experiment prompts. Open `dynamic_report.html` for runtime findings or the outcome of a failed attempt. Each attempt has a unique output folder. The audit prints the report paths and original evidence directory when available.

Preflight checks declared Android API and native ABI compatibility. Runtime memory use, native translation stability, onboarding, and Frida attachment still require testing. If an ARM64-only APK is incompatible with the selected emulator, consider the authorized rooted-phone workflow.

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

Read `static.json` and `static_report.html` in the printed output directory. Static mode does not create a dynamic report. A legitimate single APK is enough. Use a trusted source and confirm that you have permission to inspect it.

Both reports use the app label from the APK when available, with the package identifier and version below the heading. Dynamic runs save the label in `run.json` for offline reporting. If no readable label was recorded, the reports use the package identifier. To include the app homepage and the public source you used for the APK, pass `--app-homepage` and `--apk-source`. For example, use these links if you obtained WhatsApp from its Android download page.

```powershell
.\.venv\Scripts\python.exe -m auditor.audit --apk C:\path\to\WhatsApp.apk --mode static --app-homepage https://www.whatsapp.com/ --apk-source https://www.whatsapp.com/download/android
```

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
2. Select a live experiment type: messaging, custom experimental inputs, or exploratory payload capture. Choose a manual, scheduled, or passive trigger.
3. Wait for listener and adaptive instrumentation initialization. For custom inputs, enter fictional values in the app's normal interface and report per-field whether each value was entered now, earlier, or not at all. For messaging, send the exact generated test value from a separate authorized account or device. For exploratory capture, perform no marker-based correlation.
4. Confirm the trigger if prompted, then let the configured observation window finish or press Ctrl+C to preserve partial evidence. A trigger confirmation records the researcher's statement, not proof that a remote push was delivered.

A config file supplies its own observation settings. It must name the app being audited. Choose B during onboarding if registration, login, or another app setup step blocks the run. The local report retains the static findings and documents the barrier. The normal workflow uses a manual trigger. The runner can also invoke a configured Maestro flow when the researcher provides a compatible flow and executable. Android notification permission does not verify FCM registration or successful delivery.

Example experiment selections:

| Research question | Command or interaction | Evidence interpretation |
| --- | --- | --- |
| Messaging app | Run the ordinary live command and choose **Messaging**. Send the exact generated marker from a controlled account. | Marker matching can verify a distinctive value at a supported Firebase boundary; sender acceptance is not inferred from the researcher's trigger confirmation. |
| Period tracker | `audit.ps1 -Apk C:\path\to\period-tracker.apk -Mode live -ExperimentType custom_inputs -TriggerType scheduled -EnterInputs -ObserveSeconds 1800` | Define fictional date/text values, enter them through the normal app UI, and wait for the reminder. Low-entropy matches remain candidates unless context or corroboration supports them. |
| Calendar | Use `-ExperimentType custom_inputs -EnterInputs`; define a fictional event title and date, then choose manual or scheduled trigger. | Field names, typed values, entry claims, and evidence references are recorded separately. A numeric/date coincidence alone is not a confirmed finding. |
| Unfamiliar app | `audit.ps1 -Apk C:\path\to\app.apk -Mode live -ExperimentType exploratory -TriggerType passive -ObserveSeconds 600` | Captures observable payloads without a marker. Heuristic sensitive-field labels are candidates, not experimentally verified disclosures. |

### Controlled synthetic experiment

Use the authorized controlled receiver APK for `com.sfgg.pushtest`. An existing receiver build can run the synthetic workflow without a Firebase sender or service-account credential. Preparing a receiver build requires the project's private Firebase configuration.

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant plaintext
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant minimal
```

The plaintext variant injects a body and sender. The minimal variant omits the body and retains the sender, so the two runs can be compared for differences in notification propagation. This is a separate synthetic methodology, not custom-input auditing of a real app. Synthetic mode is specific to the controlled receiver.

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

See [Device pipeline](docs/DEVICE_PIPELINE.md) for component checks, clock sources, and evidence recovery.

### Resuming an existing environment

Use `audit.ps1` after restarting Windows or closing the emulator. It can start the prepared AVD and recheck its collectors. To open the emulator separately:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_avd.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\start_avd.ps1 -Name PushPrivacy-Validation -Port 5558
```

The default managed AVD uses API 34, a Pixel 5 profile, 4096 MB RAM, four cores, 8 GB storage, and preferred port 5556. Both `audit.ps1` and `setup.ps1` accept `-Api`, `-Profile`, `-RamMB`, `-Cores`, `-StorageGB`, `-Name`, and `-Port` for a new environment. Use a distinct `-Name` to request different hardware settings. Existing specifications are preserved. Use `-Gpu auto` for the default graphics selection or `-Gpu host` for host rendering. If an awake emulator has a black screen, close the verified AVD window and relaunch it with `-Gpu swiftshader`. Software rendering does not change the AVD's stored configuration. Launch logs are stored separately under `tools/bootstrap/logs/`.

The Windows launcher starts the emulator in a separate process. Ctrl+C can interrupt an audit while that process stays open. The direct `python -m auditor.audit` entry point assumes the selected device is already ready. At startup the wrapper can restore ADB root on a verified debuggable managed AVD and recheck Frida and the listener.
For slow cold starts, pass `-BootTimeoutSeconds 600`. Android documents `auto` as the general default and SwiftShader as a software rendering option. [Android Emulator graphics modes](https://developer.android.com/studio/run/emulator-acceleration#accel-graphics)

If WinGet is unavailable or restricted, ask your administrator to install approved builds of Python 3.13 x64, JDK 17, and Node.js 22+ with npm. Configure Android SDK access and rerun setup without `-InstallPrerequisites`. Respect the institution's software installation policy.

### Rooted physical research phones

This opt-in live workflow has automated tests with mocked devices. Empirical compatibility remains unverified. The implementation accepts an already-rooted ARM64 Android phone (API 30?36) with USB debugging, authorized ADB access, and Google Play services. Connect only an authorized research device and approve the USB debugging prompt. Inspect the ADB inventory, then verify the device and existing root mechanism.

```powershell
.\.venv\Scripts\python.exe -m auditor.environment
.\.venv\Scripts\python.exe -m auditor.physical_device --device SERIAL
.\audit.ps1 -Apk C:\path\to\app.apk -Mode live -DeviceType physical -Device SERIAL -AuthorizePhysical
```

For the first audit, add `-ProvisionPhysical -ListenerApk C:\path\to\listener-debug.apk` to authorize installation of the checksum-verified ARM64 Frida server and repository notification listener. The listener debug APK can be built from `notification-listener/`. The workflow uses existing ADB shell root or a supported `su -c` implementation. A phone that fails authorization or root checks is rejected.

## Sensitive data beyond messaging apps

A calendar reminder, health notification, or financial alert can carry sensitive fields even if the app has no message screen. Design an authorized test action with distinctive fictional values, record what was entered, and use a private `experiment_inputs.json` or YAML file to describe the fields for offline analysis. Provide it with `--inputs` or place it in the run folder under the documented name. Keep it separate from the evidence when you want to preserve a frozen archive.

Use `-EnterInputs` for optional prompts, `-Inputs C:\path\to\inputs.yaml` for a private configuration, or `-Explore` to capture without composing a message marker. Use independently known test metadata only when you can verify the expected value outside the capture.

The analysis supports text, dates, numbers, and structured values. Common dates, numbers, and short strings can match by chance. The evaluator requires a supported corroborating basis, such as a researcher-specified payload field or a distinctive value in the same payload, before promoting a weak match. Candidate fields, researcher annotations, and independently verified metadata have different evidentiary roles. See the [input schema and matching rules](docs/ANALYSIS_V2.md#experiment-inputs-private-analysis-side). These workflows are exercised by generated fixtures. Empirical validation outside messaging remains limited.

## Reports and evidence

| Location | Contents |
| --- | --- |
| `results/unified/<run_id>/` | `static_report.html` and `static.json` for APK analysis. For dynamic analysis, open `dynamic_report.html` and use `findings.json` for structured results. `evidence_check.json` reports evidence availability and log readability. `manifest.json` records integrity checks and configuration. Keep `attempt.json` local. |
| `runs/<run_id>/` | Original private SDK events, Android callbacks, run metadata, and applicable receipts. Local dynamic audits generate `developer_report.html` and `manifest_private.json` here by default. Use `-NoPrivateReport` to skip them. |
| Offline report output directory | The same canonical reports, with `--private` available for local inspection. Several runs also produce an `experiment_matrix.json` aggregate. |

Use **View evidence** beside a finding to see the source file, line number, and field path. When a private explorer is available, the record link opens it at that record. The **Evidence & Output Files** section links to original local files, including `fcm.jsonl` for SDK observations and `notifications.jsonl` for Android callbacks. Actual SDK payloads are `fcm_payload` records in `fcm.jsonl`. Log record counts also include lifecycle and diagnostic entries. Keep the `runs/` tree and private explorer on the research machine. Preserve the folder layout if moving a local report and its evidence together.

A **confirmed exposure** requires a correlated observation at the monitored live SDK boundary. **Potential exposure** can describe sensitive synthetic input observed propagating to a notification. **No exposure observed** is reserved for a sufficiently validated controlled experiment within its scope. An **inconclusive** finding indicates insufficient evidence for a privacy conclusion.

Measurement quality is reported separately. A verified positive can survive a coverage gap. Read the finding together with source references, clocks, app identity, and diagnostics. Older callbacks whose timing cannot be verified remain available as unchecked references and are excluded from in-window counts and reconstructed previews. A checksum manifest helps verify evidence integrity. It does not establish how the evidence was acquired.

## Offline analysis, comparisons, and campaigns

**Try reporting with generated data.** From the repository root, use Python 3.11 or later:

```text
python -m auditor.report --run tests/fixtures/reporting_v2/F01_discord_background --static tests/fixtures/reporting_v2/F01_discord_background/static.json --out reports/fixture-demo
```

Open `reports/fixture-demo/dynamic_report.html` and `reports/fixture-demo/static_report.html`. The fixture is artificial and does not represent a new Discord experiment.

Replace the example run and output names with your own. Use an output directory separate from evidence and static inputs.

```text
python -m auditor.report --run runs/example-run --static results/unified/example-run/static.json --out reports/example
python -m auditor.report --run runs/example-run --inputs inputs.yaml --out reports/typed-example
python -m auditor.report --compare runs/baseline-run runs/candidate-run --out reports/comparison
python -m auditor.report --campaign campaign.json --out reports/campaign
python -m auditor.manifest verify reports/example/manifest.json runs/example-run --static results/unified/example-run/static.json
```

Repeat `--run` for a multi-run report. Comparisons show field-level changes between two saved runs. A [campaign manifest](docs/ANALYSIS_V2.md#campaign-file) lists experiments and can record untested apps and reasons. Campaign output includes HTML, JSON, and CSV, with denominators for both attempted and successfully measured apps. Campaigns analyze saved evidence.

Add `--private` to a report command to generate the developer inspector and private manifest. Store those outputs with the original evidence.

## Validation and historical findings

**v0.2 development.** The current local worktree ran 410 automated tests, with 409 passing and one optional browser test skipped. Separate headless Chrome checks exercised the generated reports and their record links. The adaptive Frida agent builds successfully. Telegram 13.4.6 was inspected statically: its manifest service extends an obfuscated FirebaseMessagingService and overrides an obfuscated `RemoteMessage` callback; live fallback behavior has not yet been validated. The latest end-to-end device validation remains pending. December 9 clean-checkout provisioning completed on a host that already had compatible tools; a separate university-managed PC was blocked by installation policy. WhatsApp static analysis succeeded, but account onboarding failed before FCM evaluation. See PROGRESS.md for historical empirical results and current validation limits.

**Historical experiments.** The v0.1.0 preview passed 165 automated tests and completed a controlled synthetic audit on the managed emulator. Earlier controlled and Discord experiments produced the following observations:

| Experiment | Observation |
| --- | --- |
| Controlled plaintext FCM | Body and sender were observed at the SDK boundary. |
| Controlled encrypted-body FCM | Sender was exposed. The body marker was absent from the captured SDK payload and observed in an Android notification. |
| Controlled ID-only FCM | Sensitive markers were omitted by design in the tested control. |
| Discord private messages | Body exposure was confirmed in four triggered trials. Five metadata fields were independently validated in one trial. Static analysis identified 15 of 16 non-reserved observed keys in the selected comparison. |
| Controlled synthetic differential | The body appeared in the plaintext variant and disappeared in the minimal variant. Sender propagation remained observable. |

The static overlap is specific to the observed keys in that comparison. The selected historical 13-run snapshot contained seven confirmed, two potential, one scoped no-exposure-observed, and three inconclusive findings. Those counts are experiment runs. Generated fixtures contribute no empirical observations. See [PROGRESS.md](PROGRESS.md) for the experimental context and validation history.

## Limitations and privacy precautions

- Dynamic audits target managed Windows Android emulators. Rooted ARM64 research phones have a separate opt-in live workflow with mocked validation. Arbitrary AVDs and automatic split-APK installation remain unsupported. An already installed split package can be selected by name, with static inspection limited to its base APK.
- Coverage depends on a discovered, supported Firebase or RemoteMessage callback boundary, collector readiness, process lifetime, and the trigger. The collector attempts package processes visible through ADB, but isolated or short-lived processes may be missed and reattachment can leave a gap. Obfuscated callback fallback is capability-checked but has not yet been live-validated on Telegram. Results do not establish broader app coverage or user expectations.
- Marker absence can result from omitted input, unobserved delivery, or incomplete measurement. It supplies no independent proof of encryption or privacy protection.
- Use authorized apps and test accounts with fictional inputs. Protect raw captures, APKs, private inputs, private reports, and Firebase credentials. Keep them out of Git and review the readable report and exports before sharing. Redaction does not guarantee anonymity.

## Repository guide

| Path | Purpose |
| --- | --- |
| `setup.ps1`, `audit.ps1`, `scripts/` | Windows setup, environment management, and unified audit entry point |
| `analyzer.py`, `auditor/`, `matcher.py` | Static analysis, experiment execution, correlation, and reports |
| `frida/agents/`, `notification-listener/` | SDK instrumentation and independent Android listener |
| `scenarios/`, `tests/fixtures/` | Example scenarios and generated regression data |
| [Device pipeline](docs/DEVICE_PIPELINE.md), [Analysis and reporting](docs/ANALYSIS_V2.md), [Progress log](PROGRESS.md) | Runtime details, evidence formats, and validation history |
