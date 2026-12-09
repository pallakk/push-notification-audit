"""Interactive readiness checks before starting an Android observation."""

import re

from .device import AuditError
from .listener import APP, COMPONENT


class OnboardingBlocked(AuditError):
    """Researcher stopped because the app could not be prepared."""


class OnboardingCancelled(AuditError):
    """Researcher stopped before enabling collection."""


def notification_permission(output):
    """Read the target's runtime permission for Android user 0."""
    user_zero = re.search(r"(?ms)^\s*User 0:.*?(?=^\s*User \d+:|\Z)", output)
    if user_zero:
        match = re.search(
            r"(?m)^\s*android\.permission\.POST_NOTIFICATIONS: granted=(true|false)\b",
            user_zero[0],
        )
        if match:
            return match[1] == "true"
    return None


def onboard(device, package):
    """Launch the app and wait for researcher confirmation before collection."""
    device.launch(package)
    print("[APP] Finish login and setup with a test account. Observation has not started.")
    print("[APP] Enable notifications in the app and Android settings as applicable.")
    print("[APP] Android permission checks do not verify FCM registration.")
    while True:
        try:
            choice = input("[APP] Enter to check readiness, S for settings, B if blocked, C to cancel: ").strip().lower()
        except (EOFError, KeyboardInterrupt) as exc:
            raise OnboardingCancelled("Onboarding cancelled before observation") from exc
        if choice == "c":
            raise OnboardingCancelled("Onboarding cancelled before observation")
        if choice == "b":
            try:
                reason = input("[APP] Blocking issue (omit account details, optional): ").strip()
            except (EOFError, KeyboardInterrupt):
                reason = ""
            raise OnboardingBlocked(reason or "Researcher reported an onboarding barrier")
        if choice == "s":
            device.shell(
                "am start -a android.settings.APP_NOTIFICATION_SETTINGS "
                f"--es android.provider.extra.APP_PACKAGE {package}"
            )
            continue
        if choice not in ("", "continue"):
            continue
        if device.pid(package) is None:
            device.launch(package)
            print("[APP] Reopened the app. Verify setup before confirming again.")
            continue
        enabled = device.shell(
            "settings --user 0 get secure enabled_notification_listeners"
        ).split(":")
        if not {COMPONENT, APP + "/" + APP + ".AuditNotificationListener"}.intersection(enabled):
            print("[APP] Enable the audit listener in Android Notification Access, then retry.")
            continue
        api = int(device.shell("getprop ro.build.version.sdk"))
        if api >= 33:
            permission = notification_permission(device.shell(f"dumpsys package {package}"))
            if permission is not True:
                status = "denied" if permission is False else "unverified"
                print(f"[APP] Android notification permission is {status}. "
                      "Retry after reviewing settings or type 'continue' to proceed with this limitation.")
                if choice != "continue":
                    continue
                return f"Target Android notification permission {status} at onboarding"
        return None
