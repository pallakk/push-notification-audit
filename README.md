# Push Notification Privacy Auditor

Checks what an Android app leaks through its push notifications (Firebase Cloud Messaging, or FCM). Give it an app's APK and it tells you which notification fields the app might use, and, if you have the emulator set up, what actually shows up in real pushes.

EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026. Team: Pallak Dhabalia, Disha Saxena.

## v0.1.0 ? Research Preview

This is our first fixed research-testing release.

Validated on a Windows x86_64 host with hardware virtualization,
a managed Android 14 emulator, and Frida 17.24.3.

### Quick start on another Windows computer

Prerequisites:
- Git
- Internet connection
- Hardware virtualization enabled
- Sufficient disk space for the Android SDK and emulator
- Administrator access if required to install host prerequisites

Open PowerShell:

```powershell
git clone https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
git checkout v0.1.0
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites
```

Accept any necessary installation and Android SDK license prompts.
Wait for `[PASS] ENVIRONMENT READY`.

### Audit your own APK

Static analysis, without requiring a running emulator:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk "C:\path\to\target.apk" -Mode static
```

Live FCM audit:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk "C:\path\to\target.apk"
```

Complete application login using an authorized test account.
Grant required application permissions, follow the terminal prompts,
and send the generated experimental message from another device
during the observation window.

### Controlled synthetic experiment

Use the team's controlled receiver APK, shared privately:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk "C:\path\to\pushtest.apk" -Mode synthetic
```

Synthetic experiments do not require genuine Firebase delivery.
Do not publish private receiver builds or Firebase credentials.

### Reports

Open `results/unified/<run_id>/audit_report.html` in any browser.

The standalone HTML report includes:
- Privacy finding and measurement quality.
- Application identity and experiment configuration.
- Generated experimental values and matched field locations.
- Reconstructed matched notification content, when available.
- Static candidate fields and methodological limitations.

JSON and Markdown reports are also generated.
Raw evidence is stored locally under `runs/`.

### Regenerate reports offline (no emulator)

Reports can be rebuilt from existing evidence on any computer with Python. No emulator, Android SDK, Frida, Firebase credentials, internet or app account is needed. Evidence files are only read, never changed.

```
python -m auditor.report --run runs/<run_id> --static results/unified/<run_id>/static.json --out reports/<name>
python -m auditor.report --run runs/<run_id> --out reports/<name> --private     # adds the private developer report
python -m auditor.report --campaign campaign.json --out research_results       # many apps
python -m auditor.report --compare runs/<a> runs/<b> --out reports/<name>      # field-level comparison
python -m auditor.manifest verify reports/<name>/manifest.json runs/<run_id>   # integrity check
```

Main outputs: `report.html` (readable, shareable after review), `findings.json`, `manifest.json`, and, only with `--private`, `developer_report.html` (full evidence inspector, do not share). The v0.1 `audit_report.html` and `audit_summary.*` are still written.

For apps without a message screen (calendar, health, finance), put a private `experiment_inputs.json` in the run folder to define the sensitive values being tested.

Try it on generated test fixtures:

```
python -m auditor.report --run tests/fixtures/reporting_v2/F01_discord_background --static tests/fixtures/reporting_v2/F01_discord_background/static.json --out reports/fixture_demo --private
```

Fixtures in `tests/fixtures/` are invented test data, not real evidence. Full details: [`docs/ANALYSIS_V2.md`](docs/ANALYSIS_V2.md).

### Troubleshooting

If the emulator is offline or frozen, close the dedicated
PushPrivacy-Audit emulator and rerun the setup or audit command.

The startup script uses bounded ADB commands and refuses to
continue with an unexpected emulator identity.

Do not wipe unrelated emulators or delete experimental data.
A failed experiment is not evidence of privacy protection.

### Release validation

- 165 automated tests passed locally.
- Automatic environment preparation completed successfully.
- Controlled APK identity matched the installed application.
- Synthetic body and sender propagation were observed.
- HTML report generated successfully.
- Final synthetic audit exit code: 0.

Independent fresh-machine device validation is in progress.

### Known limitations

- Dynamic setup is supported on Windows x86_64.
- Static analysis can be run independently on other platforms.
- Use a compatible single APK, or an already installed package.
- Split-APK installation is not automated.
- Physical phones and arbitrary external emulators are not yet supported.
- Live experiments require a manual trigger unless a working automation
  scenario is supplied.
- Generalized third-party correlation is unit-tested; broader empirical
  application validation remains ongoing.
- Synthetic injection supports our controlled receiver only.
- HTML notification previews are reconstructions, not screenshots.
- The auditor observes the application-side SDK boundary, not network
  traffic or server-side retention.
- Three moderate npm dependency warnings remain under review.

## Project status and research contribution

As of December 7, 2026, the integrated auditing tool has been
validated on a managed Android emulator. The merged implementation
has 158 passing automated tests, independently reproduced by Pallak
from a fresh copy. The v0.1.0 research preview has 165 passing tests.

The tool brings together:

- Static identification of possible FCM payload fields.
- Runtime observation at the Firebase Messaging SDK boundary.
- A secondary instrumentation source for cross-checking payloads.
- Independent Android notification observation.
- Controlled experimental markers and evidence correlation.
- APK fingerprint verification and application-state sampling.
- Field-level privacy findings and measurement-quality assessment.
- Synthetic differential testing and regression comparison.
- Automatic JSON and Markdown reports.

See [PROGRESS.md](PROGRESS.md) for the full experimental results,
methodology, presentation figures and current development status.

## Evaluation highlights

| Evaluation | Observed result |
|---|---|
| Controlled plaintext FCM | Body and sender exposure confirmed |
| Controlled encrypted body | Sender exposed; body marker absent from payload but observed in notification |
| Controlled ID-only FCM | Sensitive markers omitted by design |
| Discord private DMs | Body exposure confirmed in four triggered trials |
| Discord metadata | Five metadata fields independently validated in one trial |
| Static/dynamic comparison | 15 of 16 non-reserved observed keys identified statically |
| Synthetic differential | Body propagation removed in minimal variant; sender propagation retained |

The Discord static/dynamic overlap corresponds to 93.75%
experiment-specific observed-key recall. This is not a general
accuracy estimate.

A selected 13-run evaluation snapshot contained seven confirmed
exposure findings, two potential exposure findings, one scoped
no-exposure-observed result, and three inconclusive results.
These are experiments, not distinct applications.

## How the auditor works

```text
APK --> Static analysis --> Candidate fields
                                  |
                           Audit scenario
                                  |
                   Android research device
                       /                \
                 FCM SDK hooks     Notification listener
                       \                /
                         Evidence matching
                                  |
                           Privacy report
```

Static findings identify possible fields. Live experiments
can establish observed exposure at the monitored SDK boundary.
Synthetic experiments demonstrate possible propagation of constructed
inputs, not genuine network delivery.

Measurement failures and missing evidence are never automatically
classified as privacy protection.

## What runs where

| Mode | What it does | Needs an emulator | Someone sends a message | Works on |
|---|---|---|---|---|
| `static` | Reads the APK and lists the notification fields the app could use | No | No | Windows, Mac, Linux |
| `synthetic` | Injects a fake push into our test app (no account needed) | Yes | No | Windows only |
| `live` | Captures a real push (for example a Discord DM) | Yes | Yes, by hand | Windows only |

Static results are only *possible* exposure. Live and synthetic results are what we actually saw.

## Static mode (any laptop)

Needs Python 3.11 or newer and git.

Mac or Linux:

```bash
git clone https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m auditor.audit --apk /path/to/app.apk --mode static
```

Windows (PowerShell):

```powershell
git clone https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m auditor.audit --apk C:\path\to\app.apk --mode static
```

The report is saved to `results/unified/<run_id>/static.json`. Get APKs from APKMirror. Never commit APKs.

## Live and synthetic modes (Windows only)

### One-time setup

From the repo folder in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites
```

This does everything in one go: installs Python, Node and Java if missing, installs the Android SDK, creates a rooted Pixel 5 emulator (Android 14, API 34), downloads and checks the matching frida-server, and builds, installs and turns on the notification listener app. It ends with `[PASS] ENVIRONMENT READY`. Run `.\setup.ps1 -Api 30` for an Android 11 emulator instead.

### Check the research environment

After creating the repository Python environment, you can inspect prerequisites and the selected emulator without starting an experiment.

```powershell
.\.venv\Scripts\python.exe -m auditor.host_readiness --check-pip --check-acceleration
.\.venv\Scripts\python.exe -m auditor.environment
.\.venv\Scripts\python.exe -m auditor.device_readiness --device emulator-5556 --name PushPrivacy-Audit
```

Host status distinguishes files found on disk from tools that responded to a version or capability check. Device status verifies the managed AVD directory, image, Frida connectivity, and listener access. A fresh listener heartbeat is verified during experiment preparation.

By default, `audit.ps1` reuses a uniquely identified running AVD or chooses an available port pair when ADB is installed. Use `-Port` to select a specific port and `-NoAutoSetup` to require an already prepared emulator. On the verified managed AVD, automatic preparation can provision a missing or stopped Frida server and grant listener access. Use `setup.ps1` for initial preparation or to install a missing audit listener. Use `-Headless` on a new launch when no emulator window is needed.

To reuse an installed app and preserve its data:

```powershell
.\audit.ps1 -Package com.example.app -Mode live
```

The audit checks a supplied APK's identity and declared SDK requirements before device preparation when the Python environment is available. Supply a single installable APK or use `-Package` for an already installed split package. The audit refuses to replace a different installed build.

### Synthetic test (our test app only)

Synthetic mode only works on our test app (`com.sfgg.pushtest`). Building it needs the team's private `google-services.json` in `receiver/app/`. Ask Pallak or Disha for it, and never commit it.

```powershell
.\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant plaintext
.\audit.ps1 -Apk C:\path\to\pushtest.apk -Mode synthetic -Variant minimal
```

### Live test (for example Discord)

```powershell
.\audit.ps1 -Apk C:\path\to\discord.apk -Mode live -Config scenarios\discord-dm-background.json
```

1. The tool installs or reuses the app and waits. Log in with a **test account**, check the app's notifications, and press Enter to confirm readiness. Follow any permission prompts and wait for the terminal's trigger instruction.
2. It prints a marker (for example `The purple penguin stole my pancakes. [AUDIT-BODY-1234567890ABCDEF]`).
3. From another device, send a message containing that marker before the indicated observation window ends.

Ready-made test setups are in `scenarios/`: our test app (`controlled-leaky`, `controlled-encrypted`, `controlled-sync`) and Discord (`discord-dm-background`, `discord-dm-foreground`, `discord-idle-background`).


### Output

Static analysis and unified reports are saved under
`results/unified/<run_id>/`.

| File | Contents |
|---|---|
| static.json | Application identity, handler classes and candidate keys |
| audit_summary.json | Structured experiment findings |
| audit_summary.md | Human-readable Markdown summary |
| scenario.json | Automatically generated scenario, when applicable |
| report.html | Readable report for a completed dynamic audit |
| findings.json | Structured findings for the readable report |
| manifest.json | Evidence integrity hashes for a dynamic audit |

Raw dynamic evidence is saved separately under `runs/<run_id>/`.

| File | Contents |
|---|---|
| run.json | Experiment metadata, environment and measurement status |
| fcm.jsonl | SDK observations and instrumentation events |
| notifications.jsonl | Android notification callbacks |
| trigger.json | Controlled live Firebase acceptance receipt, when available |
| injection.json | Synthetic injection receipt, when applicable |

New live runs record host UTC observation start and finish in
`observation_started_at` and `observation_finished_at` when observation
begins. When both Android clock samples are available and ordered,
`device_notification_window` records the first sampled Unix second
and the second after the last sample, using the existing synthetic-run
format. Its one-second resolution is coarser than notification callback
timestamps. Older live runs and runs that fail before collection may
lack these fields.

Possible privacy findings:

- **Confirmed exposure:** correlated sensitive content was observed
  at the monitored live FCM SDK boundary.
- **Potential exposure:** sensitive synthetic input propagated into
  an observed notification.
- **No exposure observed:** supported only within a sufficiently
  validated controlled experiment.
- **Inconclusive:** measurement or correlation evidence is insufficient.

These labels are separate from measurement quality.

The reports exclude raw private values by default. Treat local
capture files as sensitive research data.

## Limits

- **Mac and Linux:** only static mode for now. Device setup scripts are Windows (PowerShell) only, and Mac's Apple chips need different emulator images and Frida builds.
- **Live mode** needs someone to send the message by hand. [Maestro](https://maestro.mobile.dev/) flows can automate this (set `maestro_flow` in a scenario file), but we haven't written any yet.
- We see the push inside the app's Firebase code, not on the network itself.
- Emulator only. The tool refuses to run on a real phone.

## Future development

- Independent fresh-computer validation.
- Existing external emulator support.
- Authorized rooted physical phone support.
- Automated split-APK installation.
- Additional real-world application experiments.
- Improved evidence visualization.
- Cross-version privacy regression validation.

## Privacy rules

The repo is public. Never commit `runs/`, `results/`, `tools/`, APKs, `google-services.json`, Firebase keys, or real messages. Use test accounts only.

More detail on the device pipeline: [docs/DEVICE_PIPELINE.md](docs/DEVICE_PIPELINE.md).
