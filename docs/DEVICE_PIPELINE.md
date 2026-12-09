# Device pipeline

The supported dynamic environment is a dedicated, repository-managed
Google APIs x86_64 Android emulator on Windows. Use API 34 or API 30.
Frida client and server versions must match. For installation and common
audit commands, start with the [README](../README.md).

## Setup and device selection

Run `setup.ps1 -HostOnly -InstallPrerequisites` to prepare the Windows host
without creating or starting an emulator. An APK audit saves static evidence
before selecting or provisioning a managed emulator. Full `setup.ps1`
remains available to prepare a default device explicitly. It
prepares the host dependencies and SDK, creates or reuses a managed AVD,
verifies boot and root access, provisions Frida, and installs and tests
the independent notification listener. The default AVD is
`PushPrivacy-Audit`. To use a different API for an additional AVD, give
it a distinct name and select its name and port for later audits.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallPrerequisites
.\.venv\Scripts\python.exe -m auditor.environment
.\.venv\Scripts\python.exe -m auditor.device_readiness --device emulator-5556 --name PushPrivacy-Audit
```

Use the serial returned by discovery in the readiness command. Device
selection and repair check the running AVD name and its data directory
against the repository-managed environment. Discovery can list other
devices. Those entries do not authorize changes.

The readiness check verifies boot, API, ABI, Google Play services, root,
Frida version and connectivity, and listener installation and access.
`audit.ps1` can reuse an identified running AVD, start a stopped managed
AVD, and repair a missing or stopped Frida server or missing listener
permission. Use `-NoAutoSetup` to require an already prepared environment.
Initial provisioning and startup repairs coordinate with other audit
processes through a per-device lock. A temporary Frida outage during an
experiment is a measurement limitation. Targeted repair is a preparation
step.

The listener is installed as a debug build to support ADB `run-as`
access to its private evidence files. Android may grant the service
access to all notifications. The listener records callbacks only for
the package selected by an active experiment. The independent shell
notification test runs during listener provisioning and validates the
listener path without FCM delivery. It saves generated evidence under
`runs/smoke_*/`.

Build only the listener for a research phone from a Windows checkout with
JDK 17, Android SDK platform 35, and SDK build-tools 34.0.0 installed.

```powershell
.\receiver\gradlew.bat --project-dir .\notification-listener --no-daemon :app:assembleDebug
```

The output is `notification-listener/app/build/outputs/apk/debug/app-debug.apk`.
This invokes the tracked Gradle wrapper against the listener project.

## Recovery and physical phones

The launcher uses a detached Windows process, distinct startup logs, and
a bounded boot check that requires two successive responses from the
display service and observations of the System UI process. These checks cannot prove the host window
is visible. Use `-Gpu swiftshader` on a new launch if host graphics fail.
Unexpected ADB loss during an observation preserves the latest local
notification snapshot and any SDK records already captured.

Physical audits use independent readiness and provisioning. Select an
already-rooted ARM64 USB phone explicitly and approve ADB authorization.
See the [physical phone workflow](../README.md#rooted-physical-research-phones).
The implementation checks the device serial against Android properties,
checks existing ADB shell or su root, and pins the ARM64 Frida checksum.
Device-specific USB and su behavior still needs empirical validation.

## Experiment lifecycle

1. The unified audit inspects the supplied APK or retrieves the installed
   base APK for static analysis. It verifies the installed APK identity
   and refuses to replace a different build automatically.
2. The researcher completes login and notification setup using a test
   account, then confirms readiness. The observation timer remains stopped
   during onboarding. Android permission checks do not verify FCM
   registration.
3. Live collection starts the notification listener, attaches the Firebase
   SDK hook, establishes the requested app state when applicable, and
   rechecks the process and listener at the observation boundary.
4. The runner asks the researcher to trigger the scenario only after
   collection is ready. Foreground and background are sampled app states.
   Synthetic mode instead invokes the controlled receiver locally.
5. The runner finalizes evidence and records failures, interruptions, or
   coverage gaps. The unified CLI checks APK identity again and renders
   reports when the evidence can be analyzed.

A manual live scenario can be stored in JSON or YAML. This example can be saved as `scenarios/custom-discord.json`.

```json
{
  "package": "com.discord",
  "scenario": "discord_private_message",
  "delivery_mode": "live",
  "app_state": "background",
  "observe_seconds": 90,
  "marker_fields": {"message_body": "content"}
}
```

Run it with `.\audit.ps1 -Package com.discord -Mode live -Config .\scenarios\custom-discord.json`
on an authorized device with the app installed. A researcher-supplied
`maestro_flow` can point to a repository-local flow. The runner passes the
serial, app ID, and test marker to Maestro. The bundled scenarios support
manual testing. Controlled live FCM scenarios also require separately
authorized Firebase sender configuration and receiver access.

## What the evidence records

| File under `runs/<run_id>/` | Source and scope |
| --- | --- |
| `run.json` | Run ID, package and APK identity when available, experiment configuration, timing, app-state samples, collection status, errors, and limitations. |
| `fcm.jsonl` | Host UTC records of supported Firebase receive intents, secondary Bundle candidates, and hook and process lifecycle. |
| `notifications.jsonl` | Device UTC Android notification callbacks and listener lifecycle, including `notificationKey`, `postTimeMs`, readiness, heartbeats, and disconnects. |
| `trigger.json` | Controlled live sender acceptance receipt when generated by the controlled sender. |
| `injection.json`, `synthetic_events.jsonl` | Local synthetic receiver invocation and collector lifecycle. |
| `maestro.log` | Private automation log when a configured flow is used. |

The live runner records host UTC start and finish when observation
begins. When Android clock samples are available and ordered, the
`device_notification_window` records the first sampled Unix second and
the second after the last sample. This gives an inclusive start and
exclusive end at one-second resolution. The analysis uses these bounds
with its documented tolerance. For historical evidence it can fall back
to a recorded device-minus-host offset. Without either timing source,
callbacks remain unchecked references. See [Analysis and reporting](ANALYSIS_V2.md)
for correlation rules.

The live collector follows the main process and can reattach after a
restart. Reattachment may leave an observation gap. Listener callbacks
can identify posts and updates from the selected package, while supported
primary SDK records establish evidence at the monitored FCM boundary.
A secondary Bundle candidate alone cannot establish FCM origin. Missing
events or failed attachment can leave the result inconclusive.

## Reports and recovery

Static and dynamic reports are stored separately in `results/unified/<run_id>/`.
`static_report.html` is written immediately after successful APK analysis,
before device provisioning, app installation, or onboarding. Live and
synthetic workflows later write `dynamic_report.html`, `findings.json`,
`evidence_check.json`, and `manifest.json`. A failure keeps the
static report and creates a dynamic attempt report with stage, outcome, and
next action. The dynamic report does not repeat static candidate inventories.
Local dynamic audits place the default private payload explorer and private
manifest beside the original evidence under `runs/<run_id>/`. The dynamic
report links to local files and to specific explorer records when available.
Use `python -m auditor.report` to rebuild the standalone reports, adding
`--private` for local inspection.

The runner disables capture during normal cleanup. If the host exits
unexpectedly, the on-device listener configuration expires after its
configured interval. To stop collection immediately, disable notification
access on the verified research emulator. Keep original evidence for
recovery according to the study's retention policy. Remove a stale
device lock only after confirming that no audit or setup is running.

## Validation status

The development worktree's adaptive Firebase entry-point discovery and
separate static/dynamic outputs pass mocked regression tests; Telegram's
obfuscated manifest service and callback signature were inspected from its
APK, but no Telegram live run has been performed. The API 34 research emulator passed the independent listener
smoke check and targeted restoration of a stopped Frida server. Historical
controlled and Discord results are documented in [PROGRESS.md](../PROGRESS.md).
Fresh-machine Windows reproduction and authorized live and synthetic
end-to-end checks of the integrated version remain pending, including
repeat and interrupted-run behavior.
