# Push Notification Privacy Auditor

An experimental framework for investigating what sensitive information Android applications expose through Firebase Cloud Messaging (FCM).

Developed by **Disha Saxena and Pallak Dhabalia** for EECS 498/598: Systems for Greater Good, University of Michigan, Fall 2026.

## Motivation

Encrypting a message does not necessarily protect its push notification. Applications may send message content, personal identifiers, or other sensitive information through third-party notification services.

Inspired by [Samarin et al. (PoPETs 2024)](https://doi.org/10.56553/popets-2024-0151), we wanted to make these privacy experiments easier to conduct, reproduce, and repeat when applications update.

## What the tool does

| Mode      | Purpose                                                                                                            |
| --------- | ------------------------------------------------------------------------------------------------------------------ |
| Static    | Inspect an APK for candidate notification fields and their locations in the code.                                  |
| Live      | Observe genuine incoming FCM payloads and Android notification callbacks.                                          |
| Synthetic | Inject controlled inputs into our test app to evaluate notification data propagation without genuine FCM delivery. |

Static analysis and offline reporting work on Windows, macOS, and Linux. Device-based workflows currently require a Windows host.

## Getting started

Clone the repository:

```bash
git clone https://github.com/pallakk/push-notification-audit.git
cd push-notification-audit
```

### 1. Set up the research environment

From Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites
```

This prepares the required dependencies, Android SDK, managed emulator, Frida instrumentation, and independent notification listener.

Use `-HostOnly` if you only want to prepare the host without creating an emulator.

### 2. Audit an application

Provide an authorized Android APK:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Apk [C:\path\to\app.apk]
```

The tool first performs static analysis, then prepares a compatible managed environment for dynamic analysis. Follow the terminal prompts to complete application setup and configure the experiment.

### 3. Repeat an experiment

If the application is already installed, you can reuse the same prepared emulator without reinstalling the APK or losing application data.

For example, this is the command for our existing Discord research environment:

```powershell
powershell -ExecutionPolicy Bypass -File .\audit.ps1 -Package com.discord -Mode live -Name FCM-Research -Port 5554 -State background -ObserveSeconds 45 -NoAutoSetup
```

Replace the package, emulator name, and port with those of your own prepared managed environment.&#x20;

Once the collectors are ready, send the generated test message from a separate test account and press Enter to confirm the action.

The default live observation window is 120 seconds. Change it using `-ObserveSeconds`.

### Static analysis only

No emulator or Android SDK is required.

```bash
python -m pip install -r requirements.txt
python -m auditor.audit --apk /path/to/app.apk --mode static
```

This produces a standalone static analysis report.

## How it works

```mermaid
flowchart TD
    A[Android APK] --> B[Static analysis]
    B --> C[Candidate fields]
    B --> D[Runtime experiment]
    D --> E[Frida SDK instrumentation]
    D --> F[Android notification listener]
    E --> G[Original evidence]
    F --> G
    G --> H[Evidence analysis]
    C --> I[Static report]
    H --> J[Dynamic report]
    H --> K[Private evidence explorer]
```

**Static analysis:** We use Androguard to locate Firebase messaging handlers and inspect relevant DEX instructions for payload keys, code locations, and possible decryption or network operations.

**Dynamic analysis:** Frida instruments supported incoming Firebase SDK boundaries within the application process. A separate Android `NotificationListenerService` records posted notification callbacks.

Observing these two stages independently allows us to distinguish incoming payload content from information produced later by the application.

We observe the receiving application, not Google's servers or the sender's backend.

## Designing an experiment

Live experiments support three approaches:

| Experiment type | Example                                                                                    |
| --------------- | ------------------------------------------------------------------------------------------ |
| Messaging       | Send a unique generated message and search for it in the incoming payload.                 |
| Custom inputs   | Enter fictional health information, calendar events, or other application-specific values. |
| Exploratory     | Collect incoming payloads without specifying a known test value in advance.                |

Experiments can use manual actions, scheduled reminders, or passive observation.

Known experimental values allow us to verify disclosures. Heuristically identified sensitive fields remain candidates until supported by sufficient evidence.

## Reports and evidence

Every experiment has a unique run ID. Original observations are kept separately from derived results.

```text
results/unified/<run_id>/
â”œâ”€â”€ static_report.html
â”œâ”€â”€ static.json
â”œâ”€â”€ dynamic_report.html
â”œâ”€â”€ findings.json
â”œâ”€â”€ evidence_check.json
â””â”€â”€ manifest.json

runs/<run_id>/
â”œâ”€â”€ run.json
â”œâ”€â”€ fcm.jsonl
â”œâ”€â”€ notifications.jsonl
â””â”€â”€ developer_report.html
```

The exact files depend on the selected mode and the outcome of the experiment.

The static report includes candidate fields and supporting code locations. The dynamic report links findings to original evidence. The private developer report allows researchers to inspect individual payload records.

We distinguish four possible findings:

- **Confirmed exposure:** Supported by correlated live evidence.
- **Potential exposure:** Evidence suggests possible exposure or controlled synthetic propagation.
- **No exposure observed:** No tested exposure was observed within a sufficiently validated experimental scope.
- **Inconclusive:** Insufficient evidence to reach a privacy conclusion.

Measurement quality is evaluated separately. A failed experiment is not evidence that an application is private.

### Reanalyze an experiment

Reports can be regenerated from saved evidence without running the application again.

To try the reporting pipeline using an artificial test fixture:

```bash
python -m auditor.report --run tests/fixtures/reporting_v2/F01_discord_background --static tests/fixtures/reporting_v2/F01_discord_background/static.json --out results/fixture-demo
```

## Experimental findings

We first validated our methodology using an Android application and FCM sender that we controlled.

| Controlled design | Observed result                                   |
| ----------------- | ------------------------------------------------- |
| Plaintext         | Message body and sender exposed.                  |
| Encrypted body    | Sender exposed; encrypted body decrypted locally. |
| ID only           | Tested sensitive markers omitted by design.       |

We then applied the methodology to Discord.

In four historical triggered DM experiments, we confirmed message content exposure through FCM. In one background experiment, we also independently verified five metadata fields.

Static analysis identified 74 candidate keys. Of the 16 non-reserved keys observed in our selected live experiment, 15 were identified statically (93.75% observed-key recall).

## Repository structure

| Component                | Responsibility                                                                 |
| ------------------------ | ------------------------------------------------------------------------------ |
| `analyzer.py`            | Static APK inspection                                                          |
| `auditor/`               | Environment management, experiment execution, evidence analysis, and reporting |
| `frida/`                 | Runtime instrumentation agents                                                 |
| `notification-listener/` | Independent Android notification collection                                    |
| `receiver/`              | Controlled Android test application                                            |
| `matcher.py`             | Experimental evidence matching                                                 |
| `send.py`                | Controlled FCM sender                                                          |
| `scripts/`               | Environment setup and provisioning                                             |
| `scenarios/`             | Reusable experiment configurations                                             |
| `tests/`                 | Automated tests and generated evidence fixtures                                |
| `data/`                  | Preliminary application-selection datasets                                     |

## Testing

```bash
python -m unittest discover -s tests
```

Generated fixtures exercise successful measurements, instrumentation failures, partial coverage, and different privacy designs. They are not empirical application results.

## Limitations and responsible use

- Findings apply to the tested application version and experimental conditions.
- Missing payload fields do not independently establish encryption or privacy protection.
- Application onboarding, architecture compatibility, and instrumentation coverage can limit measurements.
- Rooted physical Android phone support has been implemented but still requires empirical validation.

Use authorized applications, controlled test accounts, and fictional experimental values. Never commit raw captures, APKs, Firebase credentials, or private experimental inputs.

## Further documentation

- [Device setup and collection pipeline](docs/DEVICE_PIPELINE.md)
- [Evidence analysis and reporting methodology](docs/ANALYSIS_V2.md)
- [Development and experimental history](PROGRESS.md)

