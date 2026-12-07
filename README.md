# Push Notification Privacy Auditor

Checks what an Android app leaks through its push notifications (Firebase Cloud Messaging, or FCM). Give it an app's APK and it tells you which notification fields the app might use, and, if you have the emulator set up, what actually shows up in real pushes.

EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026. Team: Pallak Dhabalia, Disha Saxena.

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
2. It prints a marker (for example `PLANT_3F9A...`).
3. From another device, send a message containing that marker before the watch window ends (60 seconds by default).

Ready-made test setups are in `scenarios/`: our test app (`controlled-leaky`, `controlled-encrypted`, `controlled-sync`) and Discord (`discord-dm-background`, `discord-dm-foreground`, `discord-idle-background`).

### Output

Each run saves to `results/unified/<run_id>/`: the static report, the captured push data, what showed on screen, and a summary report. Possible results: exposure found, no exposure seen, or failed/inconclusive. A failed or empty capture is never reported as "no leak".

## Limits

- **Mac and Linux:** only static mode for now. Device setup scripts are Windows (PowerShell) only, and Mac's Apple chips need different emulator images and Frida builds.
- **Live mode** needs someone to send the message by hand. [Maestro](https://maestro.mobile.dev/) flows can automate this (set `maestro_flow` in a scenario file), but we haven't written any yet.
- We see the push inside the app's Firebase code, not on the network itself.
- Emulator only. The tool refuses to run on a real phone.

## Privacy rules

The repo is public. Never commit `runs/`, `results/`, `tools/`, APKs, `google-services.json`, Firebase keys, or real messages. Use test accounts only.

More detail on the device pipeline: [docs/DEVICE_PIPELINE.md](docs/DEVICE_PIPELINE.md).
