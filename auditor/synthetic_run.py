"""Static-guided synthetic notification testing on the controlled receiver."""

import argparse
import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import frida

from .app_identity import matching_apk_metadata
from .contract import build_evidence_plan
from .device import AuditError, Device, ROOT
from .device_lock import device_run_lock
from .events import Events, utc, read_events
from .fingerprint import fingerprint_installed_apks
from .listener import Listener, device_notification_window, listener_active_at
from .findings import marker_hits, ALERT_FIELDS

PACKAGE = "com.sfgg.pushtest"

BUNDLE = ROOT / "frida/build/synthetic_agent.bundle.js"

FIELD_MAP = {
    "message_body": "text",
    "sender": "sender"
}


def save_json(path, value):
    temporary = path.with_suffix(".tmp")

    temporary.write_text(
        json.dumps(value, indent=2),
        encoding="utf-8"
    )

    temporary.replace(path)


def collect(args, *, run_id=None, lock_held=False):

    run_id = run_id or (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "_"
        + uuid.uuid4().hex[:10]
    )

    with device_run_lock(
        args.device, run_id, already_held=lock_held
    ):
        return _collect(args, run_id)


def _collect(args, run_id):

    out = ROOT / "runs" / run_id
    out.mkdir(parents=True, exist_ok=False)

    run = {
        **build_evidence_plan(
            "synthetic",
            {
                "message_body": "content",
                "sender": "metadata"
            }
        ),
        "run_id": run_id,
        "package": PACKAGE,
        "scenario": "controlled_synthetic_" + args.variant,
        "synthetic_variant": args.variant,
        "synthetic_message_id": "synthetic-" + uuid.uuid4().hex,
        "status": "initializing",
        "started_at": utc(),
        "app_state": "unknown",
        "app_state_verified": False,
        "listener_ready": False,
        "synthetic_agent_loaded": False,
        "errors": [],
        "observe_seconds": args.observe_seconds
    }
    if limitation := getattr(args, "onboarding_limitation", None):
        run["limitations"] = [limitation]

    save_json(out / "run.json", run)

    body = run["planted_values"]["message_body"]["value"]
    sender = run["planted_values"]["sender"]["value"]

    events = Events(
        out / "synthetic_events.jsonl",
        run_id,
        PACKAGE
    )

    listener = None
    session = None
    script = None
    listener_started = False
    completed = False
    interrupted = False

    print("[RUN]", out)

    try:
        device = Device(args.device, args.adb)

        run["environment"] = device.preflight(
            PACKAGE, args.server, args.start_server
        )

        run["environment"].update(
            fingerprint_installed_apks(device, PACKAGE)
        )

        # Validate static analysis against the installed APK.
        static_bytes = args.static.read_bytes()
        static = json.loads(static_bytes.decode("utf-8-sig"))

        if static["app"] != PACKAGE:
            raise ValueError("Static package mismatch")

        if static["apk_sha256"] != (
            run["environment"]["base_apk_sha256"]
        ):
            raise ValueError("Static APK fingerprint mismatch")

        run.update(matching_apk_metadata(run, static))

        candidates = {
            entry["key"] for entry in static["keys"]
        }

        required = set(FIELD_MAP.values())

        if not required <= candidates:
            raise ValueError(
                "Required injection fields missing from static candidates"
            )

        run["static_guidance"] = {
            "static_report_sha256":
                hashlib.sha256(static_bytes).hexdigest(),
            "base_apk_sha256": static["apk_sha256"],
            "handler_classes": static["handler_classes"],
            "candidate_keys": sorted(candidates),
            "selected_fields": FIELD_MAP,
            "selection_method":
                "controlled_receiver_schema_validated_against_static_candidates"
        }

        print("[PASS] Static APK identity and selected fields verified")

        device.launch(PACKAGE)
        time.sleep(2)

        listener = Listener(device, run_id, PACKAGE)
        listener.start()
        listener_started = True
        run["listener_ready"] = True

        events.emit("synthetic_listener_ready")

        pid = device.pid(PACKAGE)

        if pid is None:
            raise RuntimeError("Controlled app process missing")

        fd = frida.get_device(device.serial, timeout=10)
        session = fd.attach(pid)

        script = session.create_script(
            BUNDLE.read_text(encoding="utf-8")
        )

        def on_message(message, data):
            if message.get("type") == "error":
                run["errors"].append("Synthetic agent error")
                events.emit("synthetic_agent_error")

        script.on("message", on_message)
        script.load()

        run["synthetic_agent_loaded"] = True
        rows = listener.read()
        if not listener_active_at(rows, float(device.shell("date +%s"))):
            raise AuditError("Notification listener lost readiness before synthetic injection")
        if device.pid(PACKAGE) != pid:
            raise AuditError("Controlled receiver process changed before synthetic injection")
        run["observation_started_at"] = utc()
        run["status"] = "observing"

        save_json(out / "run.json", run)

        events.emit(
            "synthetic_injection_started",
            delivery_mode="synthetic"
        )

        # Device clock: notification timestamps originate on Android.
        device_start = int(device.shell("date +%s"))

        injection_started = utc()

        response = script.exports_sync.inject(
            body, sender, args.variant,
            run["synthetic_message_id"]
        )

        expected = {
            "sender": sender,
            "google.message_id": run["synthetic_message_id"]
        }

        if args.variant == "plaintext":
            expected["text"] = body

        if (
            response.get("event") != "synthetic_injected"
            or response.get("package") != PACKAGE
            or response.get("delivery_mode") != "synthetic"
            or response.get("planted_value") != body
            or response.get("extras") != expected
            or response.get("entrypoint") !=
                "FirebaseMessagingService.handleIntent"
        ):
            raise ValueError("Unexpected injection response")

        receipt = {
            **response,
            "run_id": run_id,
            "injection_started_at": injection_started,
            "injection_completed_at": utc()
        }

        save_json(out / "injection.json", receipt)

        events.emit(
            "synthetic_injection_completed",
            delivery_mode="synthetic"
        )

        print("[PASS] Local handler invocation completed")

        deadline = time.monotonic() + args.observe_seconds
        next_check = time.monotonic()

        while time.monotonic() < deadline:
            if time.monotonic() >= next_check:
                device.check_observation_connection()
                listener.export(out / "notifications.jsonl")
                next_check = time.monotonic() + 5
            time.sleep(0.25)

        device_end = int(device.shell("date +%s"))

        run["device_notification_window"] = device_notification_window(device_start, device_end)

        run["observation_finished_at"] = utc()

        events.emit("synthetic_observation_finished")

        completed = True

    except KeyboardInterrupt:
        interrupted = True
        print("[RUN] Interrupted; preserving local observations.", flush=True)

    except Exception as exc:
        run["errors"].append(
            type(exc).__name__ + ": " + str(exc)
        )

        print("[FAIL]", exc)

    finally:
        if listener is not None:
            try:
                if listener_started:
                    listener.stop(
                        out / "notifications.jsonl"
                    )
                else:
                    listener.configure(False)
            except Exception as exc:
                run["errors"].append(
                    "Listener cleanup: " + str(exc)
                )

        if script is not None:
            try:
                script.unload()
            except Exception as exc:
                run["errors"].append(
                    "Script cleanup: " + str(exc)
                )

        if session is not None:
            try:
                session.detach()
            except Exception as exc:
                run["errors"].append(
                    "Session cleanup: " + str(exc)
                )

        events.close()

        run["status"] = (
            "synthetic_observed"
            if completed and not run["errors"]
            else "interrupted" if interrupted else "incomplete"
        )

        run["finished_at"] = utc()

        save_json(out / "run.json", run)

        print("[STATUS]", run["status"])
        print("[EVIDENCE]", out)

    if completed and not run["errors"]:

        notes = read_events(out / "notifications.jsonl")

        print()
        print("=== Preliminary marker propagation ===")

        for name, spec in run["planted_values"].items():

            hits = []

            for event in notes:

                if (
                    event.get("event") == "notification_posted"
                    and event.get("run_id") == run_id
                    and event.get("package") == PACKAGE
                ):
                    hits.extend(marker_hits(
                        {
                            field: event.get(field)
                            for field in ALERT_FIELDS
                        },
                        spec["value"]
                    ))

            print(
                FIELD_MAP[name],
                "->",
                json.dumps(hits)
            )

    return not run["errors"] and completed


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("--device", required=True)
    parser.add_argument("--adb")
    parser.add_argument("--server")
    parser.add_argument("--start-server", action="store_true")
    parser.add_argument("--static", required=True, type=Path)
    parser.add_argument(
        "--variant",
        choices=["plaintext", "minimal"],
        default="plaintext"
    )
    parser.add_argument("--observe-seconds", type=int, default=15)

    args = parser.parse_args()

    if not 5 <= args.observe_seconds <= 120:
        parser.error("Observation window must be 5 to 120 seconds")

    if not collect(args):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
