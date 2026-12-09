"""Assess or repair the collectors on an explicitly selected managed AVD."""

import argparse
import json
import sys
import time
import uuid

from .device import AuditError, Device, SERVER
from .device_lock import device_run_lock
from .environment import parse_adb_devices, probe
from .listener import APP, COMPONENT
from .provision_frida import frida, provision, verify_managed_identity


def assess_device(device, name):
    """Probe the selected serial without rooting, installing, or collecting."""
    checks = {}
    try:
        if device.text("get-state") != "device":
            raise AuditError("Selected emulator is offline")
        config = verify_managed_identity(device, name)
    except (AuditError, OSError, ValueError, KeyError) as exc:
        return {"identity": str(exc)}
    if device.shell("getprop sys.boot_completed") != "1":
        return {"boot": "Wait for Android to finish booting"}
    display = device.shell("wm size", timeout=5, check=False)
    if "Physical size:" not in display or not device.shell(
        "pidof com.android.systemui", check=False, timeout=5
    ):
        return {"system_ui": "Android display services are unavailable. Wait for System UI, then check startup logs."}

    api = device.shell("getprop ro.build.version.sdk")
    abi = device.shell("getprop ro.product.cpu.abi")
    if (
        api not in ("30", "34") or api != str(config.get("android_api"))
        or abi != "x86_64" or abi != config.get("abi")
    ):
        checks["image"] = f"Unsupported or mismatched Android image (API {api}, ABI {abi})"
    if not device.shell("pm path com.google.android.gms", check=False).startswith("package:"):
        checks["google_services"] = "Google Play services unavailable"
    if device.shell("id -u") != "0":
        debuggable = device.shell("getprop ro.debuggable") == "1"
        checks["root_initialization" if debuggable else "root"] = (
            "ADB is not root; image is debuggable (root capability unverified)"
            if debuggable else "ADB is not root and image is not debuggable"
        )
    if checks:
        return checks

    if device.shell(f"test -x {SERVER} && echo present", check=False) != "present":
        checks["frida_missing"] = "Frida server executable missing or inaccessible"
    elif device.shell(f"{SERVER} --version", timeout=20) != frida.__version__:
        checks["frida_version"] = "Device and host Frida versions differ"
    elif not device.shell("pidof frida-server", check=False):
        checks["frida_stopped"] = "Frida server process is stopped"
    else:
        result = probe([
            sys.executable, "-c",
            "import frida,sys; "
            "raise SystemExit(not frida.get_device(sys.argv[1], timeout=10).enumerate_processes())",
            device.serial,
        ], timeout=15)
        if result["status"] != "ok":
            checks["frida_connection"] = f"Frida process enumeration {result['status']}"

    if not device.shell(f"pm path {APP}", check=False).startswith("package:"):
        checks["listener_missing"] = "Notification listener package is unavailable"
    else:
        enabled = device.shell(
            "settings --user 0 get secure enabled_notification_listeners"
        ).split(":")
        if not {COMPONENT, APP + "/" + APP + ".AuditNotificationListener"}.intersection(enabled):
            checks["listener_permission"] = "Notification access is disabled"
        access = device.call("shell", "run-as", APP, "id", check=False)
        if access.returncode:
            checks["listener_storage"] = "Listener evidence storage is inaccessible"
    return checks


def repair_plan(checks):
    """Return supported actions only when all observed failures have a repair."""
    repairs = {
        "root_initialization": "initialize_root",
        "frida_missing": "provision_frida",
        "frida_stopped": "provision_frida",
        "listener_permission": "grant_listener_access",
    }
    if checks.keys() - repairs.keys():
        return []
    return list(dict.fromkeys(action for issue, action in repairs.items() if issue in checks))


def initialize_root(device, name):
    """Restart adbd only after rechecking the selected managed image."""
    config = verify_managed_identity(device, name)
    api = device.shell("getprop ro.build.version.sdk")
    abi = device.shell("getprop ro.product.cpu.abi")
    if (api not in {"30", "34"} or api != str(config.get("android_api"))
            or abi != "x86_64" or abi != config.get("abi")
            or device.shell("getprop ro.debuggable") != "1"):
        raise AuditError("Root repair requires the verified, supported debuggable AVD image")
    device.text("root", timeout=30)
    device.text("wait-for-device", timeout=45)
    verify_managed_identity(device, name)
    if device.shell("id -u") != "0":
        raise AuditError("ADB root initialization failed. Check the managed Google APIs image.")


def repair_device(device, name):
    """Run targeted repairs under the cooperating per-device lock."""
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "_" + uuid.uuid4().hex[:10]
    with device_run_lock(device.serial, run_id):
        checks = assess_device(device, name)
        attempted = set()
        while plan := repair_plan(checks):
            action = plan[0]
            if action in attempted:
                break
            attempted.add(action)
            print(f"[REPAIR] {action}", flush=True)
            verify_managed_identity(device, name)
            if action == "initialize_root":
                initialize_root(device, name)
            elif action == "provision_frida":
                provision(device, name)
            else:
                device.shell(f"cmd notification allow_listener {COMPONENT} 0")
            checks = assess_device(device, name)
        return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--adb")
    parser.add_argument("--repair", action="store_true")
    args = parser.parse_args()
    try:
        device = Device(args.device, args.adb)
        inventory = probe([device.adb, "devices"])
        if inventory["status"] != "ok":
            raise AuditError(f"ADB device inventory {inventory['status']}")
        if "List of devices attached" not in inventory["output"].splitlines():
            raise AuditError("ADB device inventory response was unrecognized")
        if not any(row["serial"] == device.serial for row in parse_adb_devices(inventory["output"])):
            print(f"[MISSING] Selected emulator {device.serial} is not connected")
            return 2
        checks = (repair_device if args.repair else assess_device)(device, args.name)
    except (AuditError, OSError, frida.InvalidOperationError,
            frida.ServerNotRunningError, frida.TransportError) as exc:
        checks = {"assessment": str(exc)}
    if checks:
        print(json.dumps({"issues": checks, "repair_plan": repair_plan(checks)}, indent=2))
        return 1
    print("[PASS] Managed emulator, Frida connectivity and listener access verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
