# Push Notification Privacy Auditor

Checks what an Android app leaks through its push notifications (Firebase Cloud Messaging, or FCM). Give it an app's APK and it tells you which notification fields the app might use, and, if you have the emulator set up, what actually shows up in real pushes.

EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026. Team: Pallak Dhabalia, Disha Saxena.

## Project status and research contribution

As of December 7, 2026, the integrated auditing tool has been
validated on a managed Android emulator. The merged implementation
has 158 passing automated tests, independently reproduced by Pallak
from a fresh copy. The current local development version has 162
passing tests.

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

1. The tool installs the app and waits. Log in with a **test account** and press Enter.
2. It prints a marker (for example `FCM_AUDIT_BODY_3F9A123456789ABC`).
3. From another device, send a message containing that marker before the watch window ends (60 seconds by default).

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

Raw dynamic evidence is saved separately under `runs/<run_id>/`.

| File | Contents |
|---|---|
| run.json | Experiment metadata, environment and measurement status |
| fcm.jsonl | SDK observations and instrumentation events |
| notifications.jsonl | Android notification callbacks |
| trigger.json | Controlled live Firebase acceptance receipt, when available |
| injection.json | Synthetic injection receipt, when applicable |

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

## Development roadmap (December 7)

The current development branch is `feat/bring-your-own-apk`.

Locally implemented and unit-tested changes include generalized
third-party body-marker correlation, readable test messages,
and a 120-second default live observation window.

Automatic managed-emulator recovery has been partially validated:
the emulator restarted successfully, but a Frida checksum timeout
prevented completion of that recovery attempt.

The intended final researcher interface is:

```powershell
.\audit.ps1 -Apk .\target.apk
```

Planned device options will distinguish:

- Managed emulator: automatically created or reused by the tool.
- Existing emulator: researcher-owned compatible Android emulator.
- Physical phone: authorized, already-rooted research device.

Physical phone support, external emulator support and HTML reports
are not yet implemented in the merged version.

The planned HTML report will present planted test values,
matching payload locations, notification previews, static findings,
measurement errors and a plain-language interpretation.

Additional applications and independent device reproduction are
still required for broader validation.

## Privacy rules

The repo is public. Never commit `runs/`, `results/`, `tools/`, APKs, `google-services.json`, Firebase keys, or real messages. Use test accounts only.

More detail on the device pipeline: [docs/DEVICE_PIPELINE.md](docs/DEVICE_PIPELINE.md).
