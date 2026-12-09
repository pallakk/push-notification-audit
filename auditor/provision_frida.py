"""Provision Frida on a dedicated research emulator."""

import argparse
import hashlib
import json
import lzma
import re
import shutil
import time
import urllib.request
import uuid
from pathlib import Path

import frida

from auditor.device import Device, SERVER, AuditError
from auditor.environment import parse_avd_identity, parse_console_response


ROOT = Path(__file__).resolve().parents[1]

RELEASES = {
    ("17.24.3", "x86_64"):
        "44aead87103ab9738771e5eff659640fb6bf566fe83b8629444c1be99f87ce68",
    ("17.24.3", "arm64"):
        "a56beefc862e5cc6d02ba9a6203cc98057839c2097a62f8eaba867eb537b6d12",
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_managed_identity(device, name):
    """Match the running AVD's name and data directory to its manifest."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise AuditError("Invalid managed AVD name")

    manifest = (
        ROOT / "tools" / "avds" / f"{name}.avd"
        / "audit-environment.json"
    )

    if not manifest.is_file():
        raise AuditError("Provisioned AVD manifest missing")

    config = json.loads(
        manifest.read_text(encoding="utf-8-sig")
    )
    if not isinstance(config, dict) or config.get("avd_name") != name:
        raise AuditError("Invalid managed AVD manifest")

    actual_name = parse_avd_identity(device.text("emu", "avd", "name"))
    if actual_name != name:
        raise AuditError("Unexpected emulator identity")
    actual_path = parse_console_response(device.text("emu", "avd", "path"))
    if not actual_path or Path(actual_path).resolve() != manifest.parent.resolve():
        raise AuditError("Emulator is not running from the repository-managed AVD directory")
    return config


def verify_device(device, name):
    config = verify_managed_identity(device, name)

    if device.shell("getprop sys.boot_completed") != "1":
        raise AuditError("Emulator has not finished booting")

    if device.shell("id -u") != "0":
        raise AuditError("Root access unavailable")

    abi = device.shell("getprop ro.product.cpu.abi")
    api = device.shell("getprop ro.build.version.sdk")

    if abi != config.get("abi"):
        raise AuditError("Emulator architecture mismatch")

    if api != str(config.get("android_api")):
        raise AuditError("Android API mismatch")

    return abi


def obtain_server(version, abi):

    expected = RELEASES.get((version, abi))

    if not expected:
        raise AuditError(
            "No verified Frida release for this version and ABI"
        )

    filename = f"frida-server-{version}-android-{abi}"

    cache = ROOT / "tools" / "frida" / version / abi
    cache.mkdir(parents=True, exist_ok=True)

    archive = cache / (filename + ".xz")
    binary = cache / "frida-server"

    if not archive.exists():

        url = (
            f"https://github.com/frida/frida/releases/"
            f"download/{version}/{filename}.xz"
        )

        temporary = archive.with_suffix(f".{uuid.uuid4().hex}.part")

        print("[DOWNLOAD]", filename, flush=True)

        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "PushPrivacyAudit"}
            )

            with urllib.request.urlopen(
                request, timeout=120
            ) as source:

                with temporary.open("wb") as target:
                    shutil.copyfileobj(source, target)

            if sha256(temporary) != expected:
                raise AuditError(
                    "Frida download checksum mismatch"
                )

            temporary.replace(archive)

        finally:
            temporary.unlink(missing_ok=True)

    else:
        print("[REUSE] Cached Frida archive", flush=True)

    if sha256(archive) != expected:
        raise AuditError("Cached Frida archive checksum mismatch")

    print("[PASS] Official release checksum verified", flush=True)

    temporary = binary.with_suffix(f".{uuid.uuid4().hex}.tmp")

    try:
        with lzma.open(archive, "rb") as source:
            with temporary.open("wb") as target:
                shutil.copyfileobj(source, target)

        if binary.exists() and sha256(binary) == sha256(temporary):
            print("[REUSE] Verified Frida binary", flush=True)
        else:
            temporary.replace(binary)

    finally:
        temporary.unlink(missing_ok=True)

    return binary


def provision(device, name):

    abi = verify_device(device, name)

    version = frida.__version__

    binary = obtain_server(version, abi)

    expected_hash = sha256(binary)

    existing_hash = device.shell(
        f"sha256sum {SERVER}", check=False, timeout=120
    ).split()

    if existing_hash:

        if existing_hash[0] != expected_hash:
            raise AuditError(
                "Existing device Frida binary differs; "
                "refusing to overwrite it automatically"
            )

        print("[REUSE] Existing verified device binary")

    else:

        verify_device(device, name)

        print("[INSTALL] Frida server on", device.serial)

        device.text(
            "push", str(binary), SERVER, timeout=180
        )

    device.shell(f"chmod 755 {SERVER}")

    remote_hash = device.shell(
        f"sha256sum {SERVER}", timeout=120
    ).split()[0]

    if remote_hash != expected_hash:
        raise AuditError("Device binary checksum mismatch")

    print("[PASS] Installed binary checksum verified")

    remote_version = device.shell(
        f"{SERVER} --version", timeout=20
    )

    if remote_version != version:
        raise AuditError("Frida version mismatch")

    print("[PASS] Host/server version:", version)

    if not device.shell(
        "pidof frida-server", check=False
    ):

        print("[START] Frida server")

        device.shell(
            f"({SERVER} > /data/local/tmp/frida-server.log "
            "2>&1 < /dev/null &)"
        )

    for _ in range(15):

        if device.shell(
            "pidof frida-server", check=False
        ):
            break

        time.sleep(1)

    else:
        raise AuditError("Frida server did not start")

    print("[PASS] Frida server running")

    connection = frida.get_device(
        device.serial, timeout=15
    )

    processes = connection.enumerate_processes()

    if not processes:
        raise AuditError("No processes returned by Frida")

    print("[PASS] Frida process enumeration:", len(processes))
    print("[SERVER]", binary)
    print("[PASS] Frida provisioning complete")


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "--device", default="emulator-5556"
    )

    parser.add_argument(
        "--name", default="PushPrivacy-Audit"
    )

    parser.add_argument("--adb")

    args = parser.parse_args()

    try:
        provision(
            Device(args.device, args.adb),
            args.name
        )

    except Exception as exc:
        parser.exit(1, f"[FAIL] {exc}\n")


if __name__ == "__main__":
    main()
