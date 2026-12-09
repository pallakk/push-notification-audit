"""Readiness and authorized provisioning for an already-rooted USB phone."""

import argparse
import json
import shlex
import sys
import time
import uuid
from pathlib import Path

from .apk_preflight import inspect_apk
from .device import AuditError, Device, HOOK, ROOT, validate_package
from .environment import parse_adb_devices, probe
from .listener import APP, COMPONENT
from .provision_frida import RELEASES, frida, obtain_server, sha256


PHONE_SERVER = "/data/local/tmp/push-audit/frida-server"
LISTENER_APK = ROOT / "notification-listener/app/build/outputs/apk/debug/app-debug.apk"
SUPPORTED_APIS = range(30, 37)


class PhysicalDevice(Device):
    serial_pattern = r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}"

    def __init__(self, serial, adb=None):
        if serial and serial.startswith("emulator-"):
            raise AuditError("An emulator serial cannot select a physical research phone")
        super().__init__(serial, adb)
        self.identity = None
        self.root_mechanism = None

    def verify(self):
        """Read-only identity and root checks, including a bounded su probe."""
        inventory = probe([self.adb, "devices", "-l"])
        if inventory["status"] != "ok":
            raise AuditError("ADB discovery failed. Reconnect the phone and check USB debugging.")
        selected = [row for row in parse_adb_devices(inventory["output"]) if row["serial"] == self.serial]
        if len(selected) != 1 or not selected[0]["online"]:
            raise AuditError("Selected phone is unavailable or unauthorized. Unlock it and approve USB debugging.")
        if self.shell("getprop ro.kernel.qemu") == "1" or self.shell("getprop ro.boot.qemu") == "1":
            raise AuditError("Selected physical serial identifies a virtual device")
        serials = {self.shell("getprop ro.serialno"), self.shell("getprop ro.boot.serialno")}
        fingerprint = self.shell("getprop ro.build.fingerprint")
        if self.serial not in serials or not fingerprint:
            raise AuditError("Selected USB serial could not be matched to the Android device identity")
        if self.identity is not None and self.identity != fingerprint:
            raise AuditError("Selected phone identity changed during the audit")
        self.identity = fingerprint
        api = self.shell("getprop ro.build.version.sdk")
        abi = self.shell("getprop ro.product.cpu.abi")
        if not api.isdecimal() or int(api) not in SUPPORTED_APIS or abi != "arm64-v8a":
            raise AuditError(f"Unsupported physical Android image (API {api}, ABI {abi}). Requires ARM64 and API 30–36.")
        if self.shell("getprop sys.boot_completed") != "1":
            raise AuditError("Wait for the phone to finish booting")
        if self.shell("id -u") == "0":
            self.root_mechanism = "adb_shell_root"
        elif self.shell("su -c 'id -u'", check=False, timeout=8) == "0":
            self.root_mechanism = "su"
        else:
            raise AuditError("Existing root access was not available. Use an already-rooted phone and approve shell access in its root manager.")
        if (frida.__version__, "arm64") not in RELEASES:
            raise AuditError("The installed Frida client has no pinned compatible ARM64 server")
        return {
            "device": self.serial, "device_type": "physical", "android_api": int(api),
            "android_version": self.shell("getprop ro.build.version.release"),
            "abi": abi, "abis": self.shell("getprop ro.product.cpu.abilist").split(","),
            "fingerprint": fingerprint, "root": True, "root_mechanism": self.root_mechanism,
        }

    def root_shell(self, command, **kwargs):
        if self.root_mechanism not in {"su", "adb_shell_root"}:
            raise AuditError("Physical device root has not been verified")
        return self.shell(f"su -c {shlex.quote(command)}" if self.root_mechanism == "su" else command, **kwargs)

    def verify_collectors(self):
        version = self.root_shell(f"{PHONE_SERVER} --version", check=False)
        if version != frida.__version__:
            raise AuditError("Physical Frida server is missing or incompatible")
        self.verify_server_process()
        connection = probe([
            sys.executable, "-c", "import frida,sys; "
            "raise SystemExit(not frida.get_device(sys.argv[1], timeout=8).enumerate_processes())",
            self.serial,
        ], timeout=12)
        if connection["status"] != "ok":
            raise AuditError("Frida could not enumerate processes on the selected phone")
        if not self.shell(f"pm path {APP}", check=False).startswith("package:"):
            raise AuditError("Install the research notification listener with physical device authorization")
        enabled = self.shell("settings --user 0 get secure enabled_notification_listeners").split(":")
        if not {COMPONENT, APP + "/" + APP + ".AuditNotificationListener"}.intersection(enabled):
            raise AuditError("Enable Notification Access for the research listener on the phone")
        self.text("shell", "run-as", APP, "id")

    def verify_server_process(self):
        pids = self.root_shell("pidof frida-server", check=False).split()
        if len(pids) != 1 or not pids[0].isdecimal():
            raise AuditError("Expected one running audit Frida server on the phone")
        path = self.root_shell(f"readlink /proc/{pids[0]}/exe", check=False)
        if path != PHONE_SERVER:
            raise AuditError("Existing Frida process does not belong to this auditor")

    def provision(self, listener_apk=None):
        """Install only the audit components under explicit caller authorization."""
        self.verify()
        binary = obtain_server(frida.__version__, "arm64")
        expected = sha256(binary)
        self.verify()
        existing = self.root_shell(f"sha256sum {PHONE_SERVER}", check=False).split()
        if existing and existing[0] != expected:
            raise AuditError("Existing physical-device Frida binary differs. Automatic replacement is disabled.")
        if not existing:
            # Stage under the existing ADB shell UID, including on su-based phones.
            staging = f"/data/local/tmp/push-audit-{uuid.uuid4().hex}"
            self.text("push", str(binary), staging, timeout=90)
            self.root_shell(f"mkdir -p /data/local/tmp/push-audit && mv {staging} {PHONE_SERVER}"
                            f" && chown 0:0 {PHONE_SERVER} && chmod 755 {PHONE_SERVER}")
        checksum = self.root_shell(f"sha256sum {PHONE_SERVER}").split()
        if not checksum or checksum[0] != expected:
            raise AuditError("Physical device Frida checksum verification failed")
        if not self.root_shell(f"pidof frida-server", check=False):
            self.root_shell(f"({PHONE_SERVER} </dev/null >/data/local/tmp/push-audit/frida.log 2>&1 &)")
        for _ in range(8):
            if self.root_shell("pidof frida-server", check=False):
                break
            time.sleep(1)
        self.verify()
        if not self.shell(f"pm path {APP}", check=False).startswith("package:"):
            apk = Path(listener_apk) if listener_apk else LISTENER_APK
            if not apk.is_file():
                raise AuditError("Build the repository notification listener or provide its debug APK")
            if inspect_apk(apk)[0] != APP:
                raise AuditError("The supplied listener APK does not identify the research listener")
            if "Success" not in self.text("install", str(apk.resolve()), timeout=120):
                raise AuditError("Physical phone notification listener installation failed")
        self.verify()
        self.root_shell(f"cmd notification allow_listener {COMPONENT} 0")
        self.verify_collectors()

    def preflight(self, package, server_file=None, start_server=False):
        validate_package(package)
        environment = self.verify()
        if not HOOK.is_file():
            raise AuditError("Build the repository Frida agent before physical-device collection")
        self.verify_collectors()
        if not self.shell("pm path com.google.android.gms", check=False).startswith("package:"):
            raise AuditError("Google Play services is unavailable")
        if not self.shell(f"pm path {package}", check=False).startswith("package:"):
            raise AuditError("Target application is not installed on the selected phone")
        return {**environment, "package": package, "google_play_services": True,
                "frida_version": frida.__version__,
                "instrumentation_capabilities": ["sdk_process_attach", "notification_listener"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True)
    parser.add_argument("--adb")
    args = parser.parse_args()
    try:
        print(json.dumps(PhysicalDevice(args.device, args.adb).verify(), indent=2))
    except (AuditError, OSError, ValueError) as exc:
        parser.exit(2, f"[FAIL] {exc}\n")


if __name__ == "__main__":
    main()
