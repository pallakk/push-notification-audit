"""Main entry point for running an audit."""

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from zipfile import BadZipFile

from analyzer import analyze
from matcher import match_run
from auditor.device import Device, AuditError, ROOT, validate_package
from auditor.apk_preflight import check_compatibility, inspect_apk
from auditor.onboarding import OnboardingBlocked, OnboardingCancelled, onboard
from auditor.attempt import STAGES, finish_attempt
from auditor.events import utc
from auditor.input_setup import prepare_inputs
from auditor.physical_device import PhysicalDevice
from auditor.fingerprint import (
    fingerprint_installed_apks,
    parse_apk_paths
)
from auditor.provision_frida import verify_device
from auditor.device_lock import device_run_lock
from auditor.run import execute, load_config
from auditor.synthetic_run import collect, PACKAGE
from auditor.report import write_run_outputs, write_static_report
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

    resume_id = getattr(args, "resume_attempt", None)
    run_id = resume_id or (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ_")
        + uuid.uuid4().hex[:10]
    )

    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z_[a-f0-9]{10}", run_id):
        raise AuditError("Invalid prepared attempt ID")
    output = ROOT / "results" / "unified" / run_id
    if resume_id:
        attempt = json.loads((output / "attempt.json").read_text(encoding="utf-8-sig"))
        if attempt.get("status") != "prepared" or attempt.get("mode") != args.mode or not args.apk:
            raise AuditError("Only a matching prepared APK audit can be resumed")
        with (output / "resume.lock").open("x", encoding="ascii"):
            pass
    else:
        output.mkdir(parents=True, exist_ok=False)
        attempt = {
            "attempt_schema_version": 1, "run_id": run_id, "mode": args.mode,
            "package": args.package, "stage": "environment", "started_at": utc(),
            "dynamic_evaluation": "not_evaluated", "diagnostics": [],
        }
    offline_preparation = getattr(args, "preparation_failed", None) or getattr(args, "prepare_only", False)
    needs_device = (args.mode != "static" or args.apk is None) and not offline_preparation
    physical = getattr(args, "device_type", "emulator") == "physical"
    try:
        if physical and (args.mode != "live" or not getattr(args, "authorize_physical", False)):
            raise AuditError("Explicit authorization is required for a live physical-device audit")
        with (device_run_lock(args.device, run_id, physical=physical) if needs_device else nullcontext()):
            return _audit(args, run_id, output, attempt)
    except (AuditError, BadZipFile, OSError, ValueError, KeyboardInterrupt) as exc:
        status = None
        if isinstance(exc, (KeyboardInterrupt, OnboardingCancelled)):
            status = "cancelled"
        elif isinstance(exc, OnboardingBlocked):
            status = "onboarding_blocked"
        run_metadata = ROOT / "runs" / run_id / "run.json"
        if run_metadata.is_file():
            attempt["evidence_available"] = True
            attempt["dynamic_evaluation"] = "inconclusive"
            try:
                observed = json.loads(run_metadata.read_text(encoding="utf-8-sig")).get("observation_started_at")
            except (OSError, ValueError, AttributeError):
                observed = False
            if observed and attempt["stage"] == "instrumentation":
                attempt["stage"] = "observation"
                if status == "cancelled":
                    status = "observation_interrupted"
        finish_attempt(output, attempt, status=status,
                       error=str(exc) or "Researcher interrupted the audit",
                       fallback_report=True, run_dir=run_metadata.parent)
        detail = "See local diagnostics" if isinstance(exc, OnboardingBlocked) else str(exc)
        print(f"[FAIL] {attempt['status']}: {detail}", flush=True)
        if args.mode != "static":
            print("[REPORT]", output / "dynamic_report.html")
        if (output / "static_report.html").is_file():
            print("[STATIC REPORT]", output / "static_report.html")
        if run_metadata.parent.is_dir():
            print("[ORIGINAL EVIDENCE]", run_metadata.parent)
        return 130 if status in {"cancelled", "observation_interrupted"} else 2


def require_device(device, name):
    if isinstance(device, PhysicalDevice):
        device.verify()
        return
    try:
        state = device.text("get-state")
    except AuditError as exc:
        raise AuditError(
            f"{device.serial} is unavailable. Use audit.ps1 to resume the managed emulator."
        ) from exc
    if state != "device":
        raise AuditError(f"{device.serial} is {state}. Use audit.ps1 after restoring the emulator.")
    verify_device(device, name)


def _audit(args, run_id, output, attempt):

    attempt["stage"] = "static_analysis"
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

    static_path = output / "static.json"

    device = None
    installed = None
    physical = getattr(args, "device_type", "emulator") == "physical"

    # Offline static analysis does not require an emulator.
    needs_device = (
        args.mode != "static" or args.apk is None
    )

    if needs_device and args.apk is None:
        attempt["stage"] = "environment"
        device = (PhysicalDevice if physical else Device)(args.device, args.adb)
        require_device(device, args.name)

    attempt["stage"] = "static_analysis"
    if args.apk is not None:

        if attempt.get("status") == "prepared":
            static = json.loads(static_path.read_text(encoding="utf-8-sig"))
            if digest(args.apk) != static["apk_sha256"] or static["apk_sha256"] != attempt.get("base_apk_sha256"):
                raise AuditError("The supplied APK changed after static preparation. Start a new audit.")
            print("[STATIC] Reusing prepared static findings", flush=True)
        else:
            print("[STATIC] Analyzing supplied APK", flush=True)
            static = analyze(args.apk, {})
        package = static["app"]

        validate_package(package)

    else:

        package = args.package
        validate_package(package)

        print("[APK] Inspecting installed application")
        attempt["stage"] = "installation"
        if not device.shell(f"pm path {package}", check=False).startswith("package:"):
            raise AuditError("Selected package is not installed. Supply its authorized APK or choose an installed package.")

        installed = fingerprint_installed_apks(
            device, package
        )

        paths = parse_apk_paths(
            device.shell(f"pm path {package}")
        )

        remote = next(
            (path for path in paths if path.endswith("/base.apk")), None
        )
        if remote is None:
            raise AuditError("Could not identify the installed base APK")

        local = output / "installed-base.apk"

        device.text(
            "pull", remote, str(local), timeout=180
        )

        if digest(local) != installed["base_apk_sha256"]:
            raise AuditError("Pulled APK fingerprint mismatch")

        attempt["stage"] = "static_analysis"
        static = analyze(local, {})

        if static["app"] != package:
            raise AuditError("APK package identity mismatch")

    for field in ("app_homepage", "apk_source"):
        if value := getattr(args, field, None):
            static[field] = value
    write_json(static_path, static)
    write_static_report(output, static_path)
    print("[STATIC REPORT]", output / "static_report.html", flush=True)
    attempt.update(package=package, app_name=static.get("app_name"),
                   app_version=static.get("version"), base_apk_sha256=static["apk_sha256"])

    print("[PACKAGE]", package)
    print("[STATIC] Candidate keys:", len(static["keys"]))
    print("[SAVED]", static_path)

    if getattr(args, "prepare_only", False):
        attempt["stage"] = "compatibility"
        _, minimum, target, abis = inspect_apk(args.apk)
        if args.mode == "synthetic" and package != PACKAGE:
            raise AuditError("Synthetic injection currently supports the controlled receiver only")
        attempt["apk_requirements"] = {"min_api": minimum, "target_api": target, "native_abis": sorted(abis)}
        write_json(output / "attempt.json", {**attempt, "status": "prepared"})
        print("[ATTEMPT]", run_id)
        return 0

    if reason := getattr(args, "preparation_failed", None):
        attempt["stage"] = getattr(args, "preparation_stage", "environment")
        raise AuditError(reason)

    if args.mode == "static":

        print("[STATIC REPORT]", output / "static_report.html")

        print("[PASS] Static analysis complete")
        print("[NOTE] Static findings are not live exposure evidence")

        return 0

    attempt["stage"] = "environment"
    if device is None:
        device = (PhysicalDevice if physical else Device)(args.device, args.adb)
    require_device(device, args.name)
    attempt["stage"] = "compatibility"
    if args.apk is not None:
        check_compatibility(
            inspect_apk(args.apk),
            api=int(device.shell("getprop ro.build.version.sdk")),
            abis=device.shell("getprop ro.product.cpu.abilist").split(","),
        )

    if args.mode == "synthetic" and package != PACKAGE:
        raise AuditError(
            "Synthetic injection currently supports "
            "the controlled receiver only"
        )

    if args.mode == "live" and args.config:

        config = load_config(args.config)

        if config["package"] != package:
            raise AuditError("Scenario package mismatch")

    if isinstance(device, PhysicalDevice):
        attempt["stage"] = "instrumentation"
        if getattr(args, "provision_physical", False):
            device.provision(getattr(args, "listener_apk", None))
        else:
            device.verify_collectors()

    attempt["stage"] = "installation"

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
    attempt["apk_set_sha256"] = installed["apk_set_sha256"]

    attempt["stage"] = "onboarding"
    onboarding_limitation = None
    if not args.ready:
        onboarding_limitation = onboard(device, package)
        attempt["stage"] = "environment"
        require_device(device, args.name)

    attempt["stage"] = "instrumentation"
    if args.mode == "live":
        experiment_type = getattr(args, "experiment_type", None)
        if getattr(args, "explore", False):
            experiment_type = "exploratory"
        elif getattr(args, "inputs", None) or getattr(args, "enter_inputs", False):
            experiment_type = "custom_inputs"
        elif experiment_type is None and args.config:
            try:
                configured = load_config(args.config)
                experiment_type = configured.get("experiment_type")
            except (OSError, ValueError, AuditError):
                configured = {}
        if experiment_type is None and sys.stdin.isatty() and not args.config:
            print("[EXPERIMENT] Select live experiment type:")
            print("1. Messaging / generated test message")
            print("2. Custom experimental inputs")
            print("3. Exploratory FCM payload capture")
            choices = {"1": "messaging", "2": "custom_inputs", "3": "exploratory"}
            while True:
                choice = input("Selection: ").strip()
                if choice in choices:
                    experiment_type = choices[choice]
                    break
                print("Choose 1, 2, or 3.")
        experiment_type = experiment_type or "messaging"
        trigger_type = getattr(args, "trigger_type", None)
        if trigger_type is None and args.config:
            trigger_type = configured.get("trigger_type") if "configured" in locals() else None
        if trigger_type is None and sys.stdin.isatty():
            print("[OBSERVATION] Select notification trigger:")
            print("1. Manual action")
            print("2. Scheduled reminder")
            print("3. Passive observation")
            trigger_choices = {"1": "manual", "2": "scheduled", "3": "passive"}
            while True:
                choice = input("Selection [1]: ").strip() or "1"
                if choice in trigger_choices:
                    trigger_type = trigger_choices[choice]
                    break
                print("Choose 1, 2, or 3.")
        trigger_type = trigger_type or "manual"
        private_inputs = prepare_inputs(
            getattr(args, "inputs", None),
            getattr(args, "enter_inputs", False)
            or (experiment_type == "custom_inputs" and not getattr(args, "inputs", None)),
            package, run_id
        )

        exploratory = experiment_type == "exploratory"
        if experiment_type == "custom_inputs" and private_inputs is None:
            raise AuditError("Custom-input experiments require at least one private input or independently known metadata value.")
        if package == PACKAGE and private_inputs is not None:
            raise AuditError("The controlled receiver uses its fixed experimental input and sender protocol.")
        if package != PACKAGE and not (private_inputs and private_inputs["sensitive_fields"]) and not exploratory:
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
                "experiment_type": experiment_type,
                "trigger_type": trigger_type,
                "app_state": args.state,
                "observe_seconds": args.observe_seconds,
                "marker_fields": (
                    {"message_body": "content", "sender": "metadata"}
                    if package == PACKAGE else {"message_body": "content"}
                ) if experiment_type == "messaging" else {},
            })

        runner_args = SimpleNamespace(
            config=str(config_path),
            static=static_path,
            device=args.device,
            adb=args.adb,
            server=None,
            start_server=False,
            maestro=args.maestro,
            onboarding_limitation=onboarding_limitation,
            private_inputs=private_inputs,
            exploratory=exploratory,
            experiment_type=experiment_type,
            trigger_type=trigger_type,
            selected_device=device,
            physical=isinstance(device, PhysicalDevice),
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

    run_metadata = json.loads((run_path / "run.json").read_text(encoding="utf-8-sig"))
    attempt.update(evidence_available=True, dynamic_evaluation="inconclusive")
    observed = bool(run_metadata.get("observation_started_at"))
    failure_stage = "observation" if observed else "instrumentation"
    outcome = (
        ("observation_interrupted" if observed else "cancelled")
        if status == 130 or run_metadata.get("status") == "interrupted"
        else "observation_partial" if run_metadata.get("status") == "partial_coverage"
        else STAGES[failure_stage][0] if status else "completed"
    )
    attempt["stage"] = "reporting"
    report = match_run(run_path)

    # Never associate a completed experiment with another APK.
    recorded = report.get("apk_set_sha256")

    if recorded and recorded != installed["apk_set_sha256"]:
        raise AuditError(
            "Installed APK changed before evidence collection"
        )

    attempt.update(stage=failure_stage if status else "observation",
                   dynamic_evaluation=report["label"],
                   diagnostics=run_metadata.get("errors", []))
    finish_attempt(output, attempt, status=outcome)
    outcome_record = dict(attempt)
    attempt["stage"] = "reporting"
    model = build_run_model(run_path, static_path)
    model["attempt"] = outcome_record
    private = not getattr(args, "no_private_report", False)
    inputs_path = run_path / "experiment_inputs.json"
    write_run_outputs(
        output, run_path, model, static_path,
        inputs_path=inputs_path if inputs_path.is_file() else None,
        annotations_path=None, private=private, private_dir=run_path,
    )

    print("[VERDICT]", report["label"])
    print("[QUALITY]", report.get("measurement_quality"))
    print("[ORIGINAL EVIDENCE]", run_path)
    print("[DYNAMIC REPORT]", output / "dynamic_report.html")
    print("[STATIC REPORT]", output / "static_report.html")
    if private:
        print("[PRIVATE PAYLOAD EXPLORER]", run_path / "developer_report.html")

    if outcome in {"observation_interrupted", "cancelled"}:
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
    parser.add_argument("--preparation-failed", help=argparse.SUPPRESS)
    parser.add_argument("--preparation-stage", choices=("host_preparation", "environment", "compatibility",
                                                         "emulator_provisioning", "emulator_startup"),
                        default="environment", help=argparse.SUPPRESS)
    parser.add_argument("--prepare-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--resume-attempt", help=argparse.SUPPRESS)

    parser.add_argument(
        "--mode",
        choices=["static", "live", "synthetic"],
        default="live"
    )

    parser.add_argument(
        "--device"
    )
    parser.add_argument("--device-type", choices=("emulator", "physical"), default="emulator")
    parser.add_argument("--authorize-physical", action="store_true")
    parser.add_argument("--provision-physical", action="store_true")
    parser.add_argument("--listener-apk", type=Path)

    parser.add_argument(
        "--name", default="PushPrivacy-Audit"
    )

    parser.add_argument("--adb")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--maestro")
    parser.add_argument("--ready", action="store_true")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--inputs", type=Path, help="Private experimental inputs JSON or YAML")
    inputs.add_argument("--enter-inputs", action="store_true", help="Prompt for private experimental values")
    private_output = parser.add_mutually_exclusive_group()
    private_output.add_argument("--private-report", action="store_true", help=argparse.SUPPRESS)
    private_output.add_argument("--no-private-report", action="store_true", help="Skip the local private payload explorer")
    parser.add_argument("--explore", action="store_true", help="Capture without asking you to send a marker")
    parser.add_argument("--experiment-type", choices=("messaging", "custom_inputs", "exploratory"),
                        help="Live experiment type; interactive runs prompt when omitted")
    parser.add_argument("--trigger-type", choices=("manual", "scheduled", "passive"),
                        help="How a notification is expected; this records intent, not delivery")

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
    if (args.prepare_only or args.resume_attempt) and not args.apk:
        parser.error("Prepared attempts require a local APK")
    if args.device_type == "physical":
        if not args.device or not args.authorize_physical or args.mode != "live":
            parser.error("Physical audits require live mode, an explicit --device USB serial, and --authorize-physical")
    elif args.authorize_physical or args.provision_physical or args.listener_apk:
        parser.error("Physical device options require --device-type physical")
    else:
        args.device = args.device or "emulator-5556"
    if args.listener_apk and not args.provision_physical:
        parser.error("--listener-apk requires --provision-physical")

    if args.config and args.mode != "live":
        parser.error("--config requires live mode")
    if (args.inputs or args.enter_inputs or args.explore) and args.mode != "live":
        parser.error("Experimental inputs require live mode")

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
