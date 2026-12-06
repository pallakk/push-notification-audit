"""Sample target activity and process state on a test emulator."""

import re
import time

from .device import AuditError
from .events import utc


def top_resumed_package(output):
    """Parse Android top-resumed activity conservatively."""

    for label in ("topResumedActivity", "mResumedActivity"):
        packages = set()

        pattern = (
            r"^\s*" + label +
            r"\s*[:=]\s*ActivityRecord\{[^\n]*?"
            r"\bu\d+\s+([A-Za-z0-9_.$]+)/"
        )

        for match in re.finditer(
            pattern, output, flags=re.MULTILINE
        ):
            packages.add(match.group(1))

        if len(packages) == 1:
            return next(iter(packages))

        if len(packages) > 1:
            return None

    return None


def sample_app_state(device, package):
    """Observe process presence and top-resumed activity."""

    sample = {
        "timestamp": utc(),
        "state": "unknown",
        "pid": None,
        "reason": None
    }

    try:
        pid = device.pid(package)

        sample["pid"] = pid

        if pid is None:
            sample["reason"] = "Target PID not established"
            return sample

        output = device.shell(
            "dumpsys activity activities",
            timeout=5
        )

        top = top_resumed_package(output)

        if top is None:
            sample["reason"] = "Top-resumed activity unknown"
            return sample

        sample["state"] = (
            "foreground" if top == package else "background"
        )

        return sample

    except (AuditError, OSError, ValueError) as e:
        sample["reason"] = type(e).__name__
        return sample


def prepare_manual_state(device, package, requested):
    """Set the requested activity state after instrumentation attaches."""

    sample = sample_app_state(device, package)

    if requested == "unknown":
        return sample

    if requested not in {"foreground", "background"}:
        raise AuditError(
            "Requested state unsupported by the live attached collector"
        )

    if sample["state"] == requested:
        return sample

    if requested == "foreground":
        device.launch(package)
    else:
        device.shell("input keyevent KEYCODE_HOME")

    deadline = time.monotonic() + 10

    while time.monotonic() < deadline:
        sample = sample_app_state(device, package)

        if sample["state"] == requested:
            return sample

        time.sleep(0.5)

    raise AuditError(
        f"Could not establish requested state: {requested}"
    )


def summarize_app_state(samples, requested, completed):
    """Summarize sampled states without claiming continuous coverage."""

    states = {sample["state"] for sample in samples}

    stable = (
        completed
        and len(samples) >= 2
        and len(states) == 1
        and states <= {"foreground", "background"}
    )

    observed = next(iter(states)) if stable else "unknown"

    return {
        "app_state": observed,
        "app_state_verified": (
            stable
            and requested == observed
            and requested != "unknown"
        ),
        "app_state_samples": samples,
        "app_state_sample_count": len(samples),
        "app_state_method": "sampled_top_resumed_activity_and_pid"
    }
