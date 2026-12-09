"""Inspect single-APK Android requirements before preparing a device."""

import argparse
import re
import zipfile
from pathlib import Path

from androguard.core.apk import APK
from loguru import logger

from .device import AuditError, validate_package


ANDROID = "{http://schemas.android.com/apk/res/android}"


def inspect_apk(path):
    """Return the package, declared SDK requirements, and packaged native ABIs."""
    if not path.is_file() or path.suffix.lower() != ".apk":
        raise AuditError("Provide an existing single .apk file")
    try:
        with zipfile.ZipFile(path) as archive:
            if "AndroidManifest.xml" not in archive.namelist():
                raise AuditError("APK has no AndroidManifest.xml; select a single installable APK")
        apk = APK(str(path))
    except (zipfile.BadZipFile, KeyError, OSError, ValueError) as exc:
        raise AuditError(f"Could not read APK: {exc}") from exc
    manifest = apk.get_android_manifest_xml()
    if not apk.is_valid_APK() or manifest is None:
        raise AuditError("APK contains an invalid Android manifest")
    package = apk.get_package()
    validate_package(package)
    if manifest.get("split") or manifest.get(ANDROID + "isSplitRequired") == "true":
        raise AuditError("APK requires a split installation; use an already installed package")
    application = manifest.find("application")
    if application is not None and (
        application.get(ANDROID + "isSplitRequired") == "true"
        or any(item.get(ANDROID + "name") == "com.android.vending.splits.required"
               and item.get(ANDROID + "value") == "true"
               for item in application.findall("meta-data"))
    ):
        raise AuditError("APK requires a split installation; use an already installed package")
    if manifest.find("uses-split") is not None:
        raise AuditError("APK depends on another split; use an already installed package")

    minimum = apk.get_min_sdk_version()
    if minimum and not minimum.isdecimal():
        raise AuditError(f"APK requires an unrecognized Android SDK: {minimum}")
    native_abis = {
        match[1] for name in apk.get_files()
        if (match := re.fullmatch(r"lib/([^/]+)/[^/]+\.so", name))
    }
    return package, int(minimum) if minimum else None, apk.get_target_sdk_version(), native_abis


def check_compatibility(manifest, *, api, abis=None):
    _, minimum, _, native_abis = manifest
    if minimum is not None and minimum > api:
        raise AuditError(f"APK requires Android API {minimum}; selected image uses API {api}")
    if abis is not None and native_abis and native_abis.isdisjoint(abis):
        raise AuditError(
            f"APK native ABIs ({', '.join(sorted(native_abis))}) do not match "
            f"the selected device ({', '.join(abis)}). For ARM64-only apps, consider "
            "an authorized already-rooted ARM64 research phone."
        )


def main():
    logger.remove()  # Androguard emits per-record parser diagnostics at debug level.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--api", type=int, default=34, choices=(30, 34))
    parser.add_argument("--synthetic", action="store_true")
    args = parser.parse_args()
    try:
        manifest = inspect_apk(args.apk)
        check_compatibility(manifest, api=args.api)
        package, minimum, target, native_abis = manifest
        if args.synthetic:
            from .synthetic_run import PACKAGE
            if package != PACKAGE:
                raise AuditError("Synthetic injection supports the controlled receiver only")
    except AuditError as exc:
        parser.exit(2, f"[FAIL] {exc}\n")
    print(f"[APK] {package} | minimum API {minimum or 'unspecified'} | "
          f"target API {target or 'unspecified'} | native ABIs {', '.join(sorted(native_abis)) or 'none declared'}")


if __name__ == "__main__":
    main()
