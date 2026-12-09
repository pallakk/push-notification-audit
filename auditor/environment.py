"""Read-only discovery of Android research environments."""

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

from pathlib import Path

from .device import ROOT, AuditError


EMULATOR_SERIAL = re.compile(r"^emulator-\d+$")
AVD_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def probe(command, timeout=10):
    """Execute a bounded, non-provisioning discovery command."""

    try:
        result = subprocess.run(
            [str(arg) for arg in command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout
        )

    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "output": "",
            "error": f"Command exceeded {timeout} seconds"
        }

    except OSError as exc:
        return {
            "status": "unavailable",
            "output": "",
            "error": type(exc).__name__
        }

    return {
        "status": (
            "ok" if result.returncode == 0
            else "failed"
        ),
        "output": result.stdout.strip(),
        "error": result.stderr.strip()
    }


def parse_adb_devices(output):
    """Parse ADB device states without contacting offline devices."""

    devices = []

    for line in output.splitlines():

        line = line.strip()

        if (
            not line
            or line.startswith("List of devices")
            or line.startswith("*")
        ):
            continue

        parts = line.split()

        if len(parts) < 2:
            continue

        serial, state = parts[:2]

        if not re.fullmatch(
            r"[A-Za-z0-9_.:%\-\[\]]+", serial
        ):
            continue

        if state not in {
            "device",
            "offline",
            "unauthorized",
            "recovery",
            "sideload",
            "bootloader",
            "connecting",
            "authorizing",
            "rescue",
            "no"
        }:
            continue

        devices.append({
            "serial": serial,
            "state": (
                "no_permissions"
                if state == "no"
                else state
            ),
            "kind": (
                "emulator"
                if EMULATOR_SERIAL.fullmatch(serial)
                else "external"
            ),
            "online": state == "device"
        })

    return devices


def parse_avd_names(output):
    """Extract registered virtual-device names."""

    return sorted({
        line.strip()
        for line in output.splitlines()
        if AVD_NAME.fullmatch(line.strip())
    })


def parse_console_response(output):
    """Return the single value in a successful emulator-console response."""

    lines = [
        line.strip()
        for line in re.split(r"[\r\n]+", output)
        if line.strip()
    ]

    if (
        len(lines) != 2
        or lines[1] != "OK"
    ):
        return None

    return lines[0]


def parse_avd_identity(output):
    """Require one unambiguous emulator-console identity."""
    value = parse_console_response(output)
    return value if value and AVD_NAME.fullmatch(value) else None


def sdk_candidates(explicit=None, adb=None):
    """Discover likely SDK locations in precedence order."""

    values = [
        explicit,
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT")
    ]

    if adb:
        path = Path(adb).resolve()

        if path.parent.name == "platform-tools":
            values.append(str(path.parent.parent))

    if os.environ.get("LOCALAPPDATA"):
        values.append(str(
            Path(os.environ["LOCALAPPDATA"])
            / "Android"
            / "Sdk"
        ))

    values.extend([
        str(Path.home() / "Library/Android/sdk"),
        str(Path.home() / "Android/Sdk")
    ])

    seen = set()

    for value in values:

        if not value:
            continue

        path = Path(value).expanduser().resolve()

        if path in seen:
            continue

        seen.add(path)
        yield path


def discover_tools(sdk_root=None, adb=None):

    suffix = ".exe" if os.name == "nt" else ""

    adb_relative = Path("platform-tools") / ("adb" + suffix)
    explicit_adb = None
    if adb:
        executable = shutil.which(adb) or adb
        explicit_adb = Path(executable).expanduser().resolve()
        if sdk_root and explicit_adb != (
            Path(sdk_root).expanduser() / adb_relative
        ).resolve():
            raise AuditError("--adb must identify platform-tools ADB in --sdk-root.")
        if not explicit_adb.is_file():
            raise AuditError("The explicitly selected ADB executable does not exist.")

    if sdk_root:
        root = Path(sdk_root).expanduser().resolve()
    elif explicit_adb:
        root = (
            explicit_adb.parent.parent
            if explicit_adb.parent.name == "platform-tools" else None
        )
    else:
        path_adb = shutil.which("adb")
        root = next(
            (path for path in sdk_candidates(adb=path_adb)
             if (path / adb_relative).is_file()),
            None,
        )
        if root is None and path_adb:
            explicit_adb = Path(path_adb).resolve()

    sdk_adb = root / adb_relative if root else None
    adb_path = explicit_adb or (sdk_adb if sdk_adb and sdk_adb.is_file() else None)

    emulator = None

    if root is not None:

        candidate = (
            root / "emulator" / ("emulator" + suffix)
        )

        if candidate.is_file():
            emulator = str(candidate)

    return {
        "host_os": platform.system(),
        "host_architecture": platform.machine(),
        "python": sys.executable,
        "python_version": platform.python_version(),
        "java": shutil.which("java"),
        "node": shutil.which("node"),
        "npm": shutil.which(
            "npm.cmd" if os.name == "nt" else "npm"
        ),
        "sdk_root": str(root) if root else None,
        "adb": str(adb_path) if adb_path else None,
        "emulator": emulator
    }


def discover_managed_avds(root=ROOT):
    """Find repository-managed AVD manifests."""

    managed = []

    avd_root = Path(root) / "tools" / "avds"

    if not avd_root.is_dir():
        return managed

    for manifest in sorted(
        avd_root.glob("*.avd/audit-environment.json")
    ):

        try:
            data = json.loads(
                manifest.read_text(
                    encoding="utf-8-sig"
                )
            )

            name = data["avd_name"]

            if (
                not isinstance(name, str)
                or not AVD_NAME.fullmatch(name)
                or manifest.parent.name != name + ".avd"
            ):
                continue

            managed.append({
                "name": name,
                "api": data.get("android_api"),
                "abi": data.get("abi"),
                "manifest": str(manifest)
            })

        except (
            OSError,
            ValueError,
            TypeError,
            KeyError
        ):
            continue

    return managed


def discover_environment(
    sdk_root=None,
    adb=None,
    root=ROOT
):
    """Discover tools and devices without provisioning."""

    tools = discover_tools(sdk_root, adb)

    managed = discover_managed_avds(root)

    managed_names = {
        entry["name"] for entry in managed
    }

    inventory = {
        "discovery_schema_version": 1,
        "tools": tools,
        "managed_avds": managed,
        "registered_avds": [],
        "devices": [],
        "diagnostics": []
    }

    def diagnostic(component, status):
        inventory["diagnostics"].append({
            "component": component,
            "status": status
        })

    if tools["emulator"]:

        result = probe([
            tools["emulator"],
            "-list-avds"
        ])

        if result["status"] == "ok":
            inventory["registered_avds"] = (
                parse_avd_names(result["output"])
            )
        else:
            diagnostic(
                "avd_registry",
                result["status"]
            )

    else:
        diagnostic(
            "emulator_executable", "missing"
        )

    if not tools["adb"]:

        diagnostic("adb", "missing")

        return inventory

    result = probe([
        tools["adb"],
        "devices"
    ])

    if result["status"] != "ok":

        diagnostic(
            "adb_devices",
            result["status"]
        )

        return inventory

    devices = parse_adb_devices(
        result["output"]
    )

    for device in devices:

        device["avd_name"] = None
        device["managed_name_match"] = False

        # Never issue an emulator console command
        # against an offline device or physical phone.

        if (
            device["kind"] != "emulator"
            or not device["online"]
        ):
            continue

        result = probe([
            tools["adb"],
            "-s", device["serial"],
            "emu", "avd", "name"
        ])

        if result["status"] != "ok":

            device["identity_status"] = (
                result["status"]
            )

            continue

        name = parse_avd_identity(
            result["output"]
        )

        device["avd_name"] = name

        device["identity_status"] = (
            "identified" if name
            else "unverified"
        )

        # This is a name match, not authorization
        # to modify the device.

        device["managed_name_match"] = (
            name in managed_names
        )

    inventory["devices"] = devices

    return inventory


def port_pair_available(port):
    """Check the console and ADB TCP ports without claiming them."""
    with socket.socket() as console, socket.socket() as adb:
        try:
            if os.name == "nt":
                for endpoint in (console, adb):
                    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            console.bind(("127.0.0.1", port))
            adb.bind(("127.0.0.1", port + 1))
        except OSError:
            return False
    return True


def select_managed_port(inventory, name, preferred=5556):
    """Reuse a unique named running AVD, or suggest an unused port pair.

    The caller must verify the AVD data directory before any mutation.
    """
    if any(row["component"] in {"adb", "adb_devices"} for row in inventory["diagnostics"]):
        raise AuditError("Cannot select an emulator port without a successful ADB inventory")
    emulators = [row for row in inventory["devices"] if row["kind"] == "emulator"]
    if any(row["online"] and not row["avd_name"] for row in emulators):
        raise AuditError("An online emulator could not be identified; select its port explicitly")
    matches = [row for row in emulators if row["avd_name"] == name]
    if len(matches) > 1:
        raise AuditError("Multiple running emulators share the requested AVD name")
    if matches:
        port = int(matches[0]["serial"].split("-")[1])
        if port not in range(5554, 5585, 2):
            raise AuditError("Running AVD uses a port outside the supported range")
        return port
    if any(not row["online"] for row in emulators):
        raise AuditError("An offline emulator may be the requested AVD; resolve it before automatic selection")
    occupied = {int(row["serial"].split("-")[1]) for row in emulators}
    for port in (preferred, *(port for port in range(5554, 5585, 2) if port != preferred)):
        if port not in occupied and port_pair_available(port):
            return port
    raise AuditError("No free supported emulator port pair")


def choose_managed_avd(inventory, minimum_api=0, requested_api=None, native_abis=()):
    """Prefer an online compatible repository-managed AVD, without changing its specification."""
    apis = [api for api in (30, 34)
            if api >= minimum_api and (requested_api is None or api == requested_api)]
    if not apis:
        raise AuditError("No supported managed Android API meets the APK minimum. Review the static report and use an authorized compatible device.")
    managed = inventory["managed_avds"]
    online = {device.get("avd_name") for device in inventory["devices"] if device["online"]}
    observed_abis = {device.get("avd_name"): set(device["abis"])
                     for device in inventory["devices"] if device.get("abis")}
    compatible = [avd for avd in managed if avd.get("api") in apis and avd.get("abi") == "x86_64"]
    eligible = [avd for avd in compatible if (
        not native_abis or avd["name"] not in observed_abis
        or observed_abis[avd["name"]].intersection(native_abis)
    )]
    if compatible and not eligible:
        raise AuditError("Existing managed images do not report a compatible ABI. Consider an authorized rooted ARM64 phone.")
    if eligible:
        chosen = min(eligible, key=lambda avd: (
            avd["name"] not in online, avd["name"] != "PushPrivacy-Audit", avd["name"]
        ))
        return {"name": chosen["name"], "api": chosen["api"]}

    api = max(apis)
    occupied = set(inventory["registered_avds"]) | {avd["name"] for avd in managed}
    for name in ("PushPrivacy-Audit", f"PushPrivacy-Audit-API{api}"):
        if name not in occupied:
            return {"name": name, "api": api}
    raise AuditError("Compatible AVD names are already in use. Choose a new -Name for provisioning.")


def main():

    parser = argparse.ArgumentParser(
        description="Discover Android research environments"
    )

    parser.add_argument("--sdk-root")
    parser.add_argument("--adb")
    parser.add_argument("--select-port", metavar="AVD_NAME")
    parser.add_argument("--choose-managed", action="store_true")
    parser.add_argument("--minimum-api", type=int, default=0)
    parser.add_argument("--requested-api", type=int, choices=(30, 34))
    parser.add_argument("--native-abi", action="append", default=[])

    args = parser.parse_args()

    try:
        inventory = discover_environment(sdk_root=args.sdk_root, adb=args.adb)
        if args.choose_managed:
            if args.native_abi:
                manifests = {avd["name"]: Path(avd["manifest"]).parent
                             for avd in inventory["managed_avds"]}
                for device in inventory["devices"]:
                    if not device.get("managed_name_match") or not device["online"]:
                        continue
                    command = [inventory["tools"]["adb"], "-s", device["serial"]]
                    identity = probe(command + ["emu", "avd", "path"])
                    path = parse_console_response(identity["output"]) if identity["status"] == "ok" else None
                    if not path or Path(path).resolve() != manifests[device["avd_name"]].resolve():
                        continue
                    abis = probe(command + ["shell", "getprop", "ro.product.cpu.abilist"])
                    if abis["status"] == "ok" and abis["output"]:
                        device["abis"] = abis["output"].split(",")
            print(json.dumps(choose_managed_avd(
                inventory, args.minimum_api, args.requested_api, args.native_abi
            )))
            return
        if args.select_port:
            print(select_managed_port(inventory, args.select_port))
            return
    except AuditError as exc:
        parser.error(str(exc))

    print(json.dumps(inventory, indent=2))


if __name__ == "__main__":
    main()
