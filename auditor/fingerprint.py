"""Fingerprint installed APKs without copying them to the host."""

import hashlib
import json
import re

from .device import AuditError, validate_package


def parse_apk_paths(output):
    paths = []

    for line in output.splitlines():
        line = line.strip()

        if not line.startswith("package:"):
            continue

        path = line.removeprefix("package:")

        if not re.fullmatch(
            r"/[A-Za-z0-9_./=+~-]+[.]apk", path
        ):
            raise AuditError("Unexpected installed APK path")

        paths.append(path)

    if not paths:
        raise AuditError("No installed APK paths found")

    names = [path.rsplit("/", 1)[-1] for path in paths]

    if len(set(names)) != len(names):
        raise AuditError("Duplicate installed APK filenames")

    if "base.apk" not in names:
        raise AuditError("Installed base APK not identified")

    return sorted(paths)


def parse_sha256(output):
    parts = output.strip().split()

    if not parts or not re.fullmatch(
        r"[a-fA-F0-9]{64}", parts[0]
    ):
        raise AuditError("Invalid APK SHA-256 output")

    return parts[0].lower()


def artifact_digest(artifacts):
    """Hash a canonical manifest of APK filenames and digests."""

    manifest = [
        {
            "name": item["name"],
            "sha256": item["sha256"]
        }
        for item in sorted(
            artifacts, key=lambda item: item["name"]
        )
    ]

    canonical = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(canonical).hexdigest()


def fingerprint_installed_apks(device, package):
    validate_package(package)

    paths = parse_apk_paths(
        device.shell(f"pm path {package}")
    )

    artifacts = []

    for path in paths:
        sha256 = parse_sha256(
            device.shell(
                f"sha256sum {path}",
                timeout=60
            )
        )

        artifacts.append({
            "name": path.rsplit("/", 1)[-1],
            "sha256": sha256
        })

    final_paths = parse_apk_paths(
        device.shell(f"pm path {package}")
    )

    if paths != final_paths:
        raise AuditError(
            "Installed APK paths changed during fingerprinting"
        )

    base = next(
        item for item in artifacts
        if item["name"] == "base.apk"
    )

    return {
        "base_apk_sha256": base["sha256"],
        "apk_set_sha256": artifact_digest(artifacts),
        "installed_apks": artifacts,
        "apk_count": len(artifacts),
        "fingerprint_method": "device_sha256sum_v1"
    }
