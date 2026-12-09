"""Unified privacy auditing entry point."""

import argparse
import hashlib
import json
import os
import re
import uuid
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from analyzer import analyze
from matcher import match_run
from auditor.device import Device, AuditError, ROOT, validate_package
from auditor.apk_preflight import check_compatibility, inspect_apk
from auditor.onboarding import onboard
from auditor.fingerprint import (
    fingerprint_installed_apks,
    parse_apk_paths
)
from auditor.provision_frida import verify_device
from auditor.device_lock import device_run_lock
from auditor.run import execute, load_config
from auditor.synthetic_run import collect, PACKAGE
from auditor.summary import build_summary, markdown_report
from auditor.html_report import html_report
from auditor.report import write_run_outputs
from auditor.report_model import build_run_model


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(
        json.dumps(value, indent=2),
        encoding="utf-8"
    )


def audit(args):

    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ_")
        + uuid.uuid4().hex[:10]
    )

    needs_device = (
        args.mode != "static" or args.apk is None
    )

    ownership = (
        device_run_lock(args.device, run_id)
        if needs_device else nullcontext()
    )

    with ownership:
        return _audit(args, run_id)


def _audit(args, run_id):

    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.name):
        raise AuditError("Invalid AVD name")

    if args.apk is not None:

        args.apk = args.apk.resolve()

        if (
            not args.apk.is_file()
            or args.apk.suffix.lower() != ".apk"
        ):
            raise AuditError("A single APK file is required")

    if args.config is not None:
        args.config = args.config.resolve()

    os.chdir(ROOT)

    output = ROOT / "results" / "unified" / run_id
    output.mkdir(parents=True, exist_ok=False)

    static_path = output / "static.json"

    device = None
    installed = None

    # Offline static analysis does not require an emulator.
    needs_device = (
        args.mode != "static" or args.apk is None
    )

    if needs_device:

        device = Device(args.device, args.adb)
        verify_device(device, args.name)
        if args.apk is not None:
            check_compatibility(
                inspect_apk(args.apk),
                api=int(device.shell("getprop ro.build.version.sdk")),
                abis=device.shell("getprop ro.product.cpu.abilist").split(","),
            )


    if args.apk is not None:

        print("[STATIC] Analyzing supplied APK", flush=True)

        static = analyze(args.apk, {})
        package = static["app"]

        validate_package(package)

    else:

        package = args.package
        validate_package(package)

        print("[APK] Inspecting installed application")

        installed = fingerprint_installed_apks(
            device, package
        )

        paths = parse_apk_paths(
            device.shell(f"pm path {package}")
        )

        remote = next(
            path for path in paths
            if path.endswith("/base.apk")
        )

        local = output / "installed-base.apk"

        device.text(
            "pull", remote, str(local), timeout=180
        )

        if digest(local) != installed["base_apk_sha256"]:
            raise AuditError("Pulled APK fingerprint mismatch")

        static = analyze(local, {})

        if static["app"] != package:
            raise AuditError("APK package identity mismatch")

    for field in ("app_homepage", "apk_source"):
        if value := getattr(args, field, None):
            static[field] = value
    write_json(static_path, static)

    print("[PACKAGE]", package)
    print("[STATIC] Candidate keys:", len(static["keys"]))
    print("[SAVED]", static_path)

    if args.mode == "static":

        summary = build_summary([], [static_path])

        write_json(output / "audit_summary.json", summary)

        (output / "audit_summary.md").write_text(
            markdown_report(summary), encoding="utf-8"
        )

        (output / "audit_report.html").write_text(
            html_report(summary), encoding="utf-8"
        )

        print("[REPORT]", output / "audit_report.html")

        print("[PASS] Static analysis complete")
        print("[NOTE] Static findings are not live exposure evidence")

        return 0

    if args.mode == "synthetic" and package != PACKAGE:
        raise AuditError(
            "Synthetic injection currently supports "
            "the controlled receiver only"
        )

    if args.mode == "live" and args.config:

        config = load_config(args.config)

        if config["package"] != package:
            raise AuditError("Scenario package mismatch")

    verify_device(device, args.name)

    if args.apk is not None:

        present = device.shell(
            f"pm path {package}", check=False
        ).startswith("package:")

        if present:

            installed = fingerprint_installed_apks(
                device, package
            )

            if (
                installed["base_apk_sha256"]
                != static["apk_sha256"]
                or installed["apk_count"] != 1
            ):
                raise AuditError(
                    "A different APK set is already installed. "
                    "Refusing to replace it automatically."
                )

            print("[REUSE] Identical installed APK")

        else:

            print("[INSTALL]", package)

            result = device.text(
                "install", str(args.apk), timeout=180
            )

            if "Success" not in result:
                raise AuditError("APK installation failed")

    installed = fingerprint_installed_apks(
        device, package
    )

    if installed["base_apk_sha256"] != static["apk_sha256"]:
        raise AuditError(
            "Static and installed APK identities differ"
        )

    print("[PASS] Static/installed APK identity verified")

    onboarding_limitation = None
    if not args.ready:
        onboarding_limitation = onboard(device, package)
        verify_device(device, args.name)

    if args.mode == "live":

        if package != PACKAGE:
            print(
                "[INFO] Third-party audit: send the exact "
                "generated test message to this app."
            )

        config_path = args.config

        if config_path is None:

            config_path = output / "scenario.json"

            write_json(config_path, {
                "package": package,
                "scenario": "manual_live",
                "delivery_mode": "live",
                "app_state": args.state,
                "observe_seconds": args.observe_seconds,
                "marker_fields": (
                    {"message_body": "content", "sender": "metadata"}
                    if package == PACKAGE
                    else {"message_body": "content"}
                )
            })

        runner_args = SimpleNamespace(
            config=str(config_path),
            device=args.device,
            adb=args.adb,
            server=None,
            start_server=False,
            maestro=args.maestro,
            onboarding_limitation=onboarding_limitation,
        )

        status = execute(
            runner_args, run_id=run_id, lock_held=True
        )

    else:

        runner_args = SimpleNamespace(
            device=args.device,
            adb=args.adb,
            server=None,
            start_server=False,
            static=static_path,
            variant=args.variant,
            observe_seconds=args.observe_seconds,
            onboarding_limitation=onboarding_limitation,
        )

        status = (
            0 if collect(
                runner_args, run_id=run_id, lock_held=True
            )
            else 1
        )

    run_path = ROOT / "runs" / run_id

    if not (run_path / "run.json").is_file():
        raise AuditError("Experiment evidence was not created")

    report = match_run(run_path)

    # Never associate a completed experiment with another APK.
    recorded = report.get("apk_set_sha256")

    if recorded and recorded != installed["apk_set_sha256"]:
        raise AuditError(
            "Installed APK changed before evidence collection"
        )

    summary = build_summary(
        [run_path], [static_path]
    )

    write_json(
        output / "audit_summary.json",
        summary
    )

    (output / "audit_summary.md").write_text(
        markdown_report(summary),
        encoding="utf-8"
    )

    run_metadata = json.loads(
        (run_path / "run.json").read_text(encoding="utf-8-sig")
    )

    (output / "audit_report.html").write_text(
        html_report(summary, run_metadata),
        encoding="utf-8"
    )

    model = build_run_model(run_path, static_path)
    write_run_outputs(
        output, run_path, model, static_path,
        inputs_path=None, annotations_path=None, private=False,
    )

    print("[VERDICT]", report["label"])
    print("[QUALITY]", report.get("measurement_quality"))
    print("[EVIDENCE]", run_path)
    print("[REPORT]", output / "report.html")

    if status == 130:
        return 130

    if (
        status != 0
        or report["label"] == "Inconclusive"
        or report.get("measurement_quality")
            != "complete_within_scope"
    ):
        return 2

    return 0


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    target = parser.add_mutually_exclusive_group(
        required=True
    )

    target.add_argument("--apk", type=Path)
    target.add_argument("--package")
    parser.add_argument("--app-homepage", help="Public app homepage to show on the static report")
    parser.add_argument("--apk-source", help="Public source URL for the APK being audited")

    parser.add_argument(
        "--mode",
        choices=["static", "live", "synthetic"],
        default="live"
    )

    parser.add_argument(
        "--device", default="emulator-5556"
    )

    parser.add_argument(
        "--name", default="PushPrivacy-Audit"
    )

    parser.add_argument("--adb")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--maestro")
    parser.add_argument("--ready", action="store_true")

    parser.add_argument(
        "--variant",
        choices=["plaintext", "minimal"],
        default="plaintext"
    )

    parser.add_argument(
        "--state",
        choices=["foreground", "background", "unknown"],
        default="background"
    )

    parser.add_argument(
        "--observe-seconds", type=int
    )

    args = parser.parse_args()

    if args.config and args.mode != "live":
        parser.error("--config requires live mode")

    if args.observe_seconds is None:
        args.observe_seconds = (
            15 if args.mode == "synthetic" else 120
        )

    maximum = 120 if args.mode == "synthetic" else 1800

    if not 5 <= args.observe_seconds <= maximum:
        parser.error("Invalid observation duration")

    try:
        raise SystemExit(audit(args))

    except (AuditError, OSError, ValueError) as exc:
        parser.exit(2, f"[FAIL] {exc}\n")


if __name__ == "__main__":
    main()
