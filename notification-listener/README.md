# Notification Audit Listener

Independent Android notification observation for the capstone. Use only the dedicated research emulator with controlled synthetic test data. The app records the selected package only during an active bounded runner configuration. Records live in private app storage, not system logcat. This is not a Firebase interception method.

Build the debug APK in Android Studio after running `SETUP-WINDOWS.ps1`, grant Notification Access via the app's button, and run `python -m auditor.listener --device emulator-5554` from the parent repository. For complete setup, tests, data contract and limitations see `../docs/DEVICE_PIPELINE.md`.
