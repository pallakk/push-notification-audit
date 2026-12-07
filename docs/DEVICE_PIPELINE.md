# Device pipeline — implementation and validation

This patch adds new modules beside the existing `auditor/collector.py` and preserves the controlled `receiver/` and the Frida agent. It does not modify Pallak's analysis/scenario implementation. Development target: rooted Google APIs x86_64 AVDs, API 30 and 34, Frida 17.24.3. Use team-controlled test accounts only. Stop the earlier PowerShell watcher before running this runner; never run two collectors or smoke tests on the same device concurrently.

## Windows setup from repo root

Use the branch that already includes `auditor/collector.py`, `package.json` and the existing Frida agent (`feat/automated-fcm-collector` at the time this patch was authored). Review local work before extracting. The patch adds new files and replaces the previously supplied **local** `notification-listener/` prototype. Do not overwrite uncommitted listener changes without checking them.

```powershell
$python = 'C:\Users\Dell\fcm-privacy-auditor\.venv\Scripts\python.exe'
$adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
& $python -m pip install -r requirements-device.txt
& $python -m unittest discover -s tests -p test_device_pipeline.py -v
npm ci
npm run build:frida
& $adb devices -l
& $python -m auditor.device --device emulator-5554 --adb $adb --package org.iggymedia.periodtracker --start-server --server .\tools\frida\frida-server
```

Preflight verifies the actual selected device, boot, API/ABI, Google Play services, installed app/version, compiled agent, root, server executable/version/process, and Frida connection. It can start the already-verified server; it never silently downloads one. Frida attachment is separately verified in the runner. If the serial has changed, use the actual device serial. Only boot the intended test AVD.

## Listener (one-time build and permission grant)

```powershell
powershell -ExecutionPolicy Bypass -File .\notification-listener\SETUP-WINDOWS.ps1
```

Open `notification-listener/` as a separate project in Android Studio. Use SDK 35 and JDK 17 (or the bundled compatible JDK), sync and Run the debug `app` on the same AVD. Open the listener app, tap its button and enable Notification Access for Notification Audit Listener. Android may grant access to all notifications, but the app intentionally records only the selected package while a run is active, and never uploads data. No account credentials needed. Disable notification access when done with the research.

```powershell
& $python -m auditor.listener --device emulator-5554 --adb $adb
```

Expected: `[PASS] Independent notification listener captured synthetic shell notification.` This validates notification capture, **not** FCM. Logs are in `runs/smoke_*/notifications.jsonl` and in the listener's private files directory. A debug build is required for `run-as`. If Android Studio build fails, keep the exact Gradle error and fix it before proceeding.

## Run a real experiment

```powershell
& $python -m auditor.run --device emulator-5554 --adb $adb --config scenarios/device-flo-smoke.json --start-server --server .\tools\frida\frida-server
```

The runner starts the listener, starts Flo if necessary, attaches the existing SDK agent, waits for hook-ready, prints a unique synthetic marker, and opens a bounded manual observation window. `inconclusive_no_events` is a valid smoke-run result, not a privacy finding. The controlled receiver scenario (`scenarios/device-controlled-manual.json`) requires the team's receiver APK and Firebase sender configured privately. Trigger a push using the printed marker with the existing sender from another terminal; use only the team's Firebase project. Do not send synthetic FCM via a third-party app's infrastructure.

## Interface for Pallak

Scenario JSON (YAML accepted if PyYAML installed):

```json
{"package":"com.discord","scenario":"discord_private_message","maestro_flow":null,"observe_seconds":90,"flow_timeout_seconds":120}
```

`maestro_flow` can be a repository-relative path to a checked-in YAML flow. The runner invokes `maestro --device SERIAL test -e APP_ID=PACKAGE -e AUDIT_MARKER=MARKER FLOW`. Pallak owns the flows and report module; this package includes manual-only smoke configs. Verify Maestro's executable path and host/device compatibility before claiming automation works. If sender actions require a second device, document the manual trigger, do not misrepresent as fully automated. Use the supplied marker variable in flow, never a real message.

Per-run output under `runs/<run_id>/`:

- `run.json`: run metadata, environment, scenario, marker, UTC boundaries, status, counts, errors and limitations. Measurement status only, not a privacy verdict.
- `fcm.jsonl`: host UTC timestamps, run_id, package, event, pid where relevant. `fcm_payload` contains the SDK intent payload and `marker_found`; other SDK intents recorded as `fcm_sdk_intent`. `hook_ready`, `coverage_gap`, `coverage_restored`, `attach_error`, `script_error`, `hook_error`, `parse_error`, `scenario_started`, `scenario_completed`, `observation_finished` establish lifecycle. Not all Firebase delivery paths enter this method.
- `notifications.jsonl`: device UTC timestamps, run_id, package, event, title/text/bigText/subText/textLines, channelId, notificationKey and postTimeMs for posted events. `listener_ready`, `listener_heartbeat`, `listener_disconnected` establish coverage. Callbacks can represent updates, not distinct alerts.
- `maestro.log` if applicable. All files private; never commit raw logs. Host/device clock offset is estimated in run.json (device seconds minus host seconds). Correlation must allow clock skew and avoid assuming temporal proximity proves origin.

Statuses: `fcm_observed`, `notification_only_origin_unknown`, `inconclusive_no_events`, `partial_coverage`, `failed`, `interrupted`. A marker absent from captured SDK fields is not proof of encryption or no exposure; SDK processing is not equivalent to a network-wire capture. FCM observed requires an inbound receive intent action, not just any SDK intent. `fcm_observed` can be unrelated to the scenario unless correlated. Listener only observes posted events from selected package, not exact lock-screen display. Keep preflight/attachment blind spots and foreground/background state in methodology. Collector reconnects when main process restarts while Frida server is available; it does not guarantee coverage before reattachment, and does not restart a dead server mid-run. No auto relaunch of a killed app during observation, to avoid altering test conditions. Explicitly test reconnect on your emulator. Manual smoke tests are not the final Maestro integration.

## Acceptance tests before calling this complete

- [ ] Preflight on API 30 and API 34; wrong device or missing server/app fails safely.
- [ ] Listener shell smoke test and controlled FCM notification smoke test.
- [ ] Controlled plaintext marker appears in FCM SDK evidence and correlates with displayed notification where expected.
- [ ] Controlled minimal and encrypted tests; document which delivery modes are covered.
- [ ] App process dies/restarts during a test; `coverage_gap` and `coverage_restored` events are present. For a test app only, stop/relaunch it during an observation window; note that force-stop changes push delivery behavior.
- [ ] Deliberate Frida/server failure produces failed/partial coverage, not a privacy verdict.
- [ ] A no-event run remains inconclusive.
- [ ] (Optional, future work) Maestro scenario completes and emits a report via Pallak's analysis code. Without Maestro, live runs use manual mode.
- [ ] Teammate reproduces using clean checkout and the top-level README.md (static mode on Mac; live/synthetic from a fresh folder on Windows).

Unit tests are runnable with Python standard library and do not require an Android SDK or Frida session. They cover config validation, JSONL, summaries, interruption and heartbeat-gap classification. Live device attachment, APK compilation, listener grant, Maestro and actual delivery remain to be validated on the target machine.

## Privacy and cleanup

Repo is public. Inspect `git status` and `git diff --cached` before commit. Do not add `runs/`, `tools/frida/`, APKs, tokens, credentials, `local.properties`, `google-services.json`, or real health data. Stage the specific new source directories/files, not `git add .`. The runner disables the listener capture at normal exit; if the host dies the listener's on-device config expires after 45 minutes. To stop immediately, disable Notification Access on the emulator. Original on-device logs remain in private app storage for recovery; delete test artifacts after the agreed retention period. A stale local device lock must only be removed when no active experiment is running. Never collect unrelated users' messages.
