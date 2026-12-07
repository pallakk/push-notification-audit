"""Sender-side evidence for controlled live experiments."""

import json
from pathlib import Path
from datetime import datetime, timezone

from .contract import SCHEMA_VERSION

CONTROLLED_PACKAGE = "com.sfgg.pushtest"
VALID_MODES = {"leaky", "encrypted", "sync"}


def utc():
    return datetime.now(timezone.utc).isoformat()


def prepare_controlled_trigger(run_dir, mode):
    """Read an active run and prepare a controlled send."""
    if mode not in VALID_MODES:
        raise ValueError("Invalid controlled sender mode")

    run_dir = Path(run_dir)

    run = json.loads(
        (run_dir / "run.json").read_text(encoding="utf-8")
    )

    if run.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported evidence schema")

    if run.get("package") != CONTROLLED_PACKAGE:
        raise ValueError("Not our controlled test application")

    if run.get("delivery_mode") != "live":
        raise ValueError("Controlled sender requires live mode")

    if run.get("status") != "observing":
        raise ValueError("Experiment is not actively observing")

    if not run.get("observation_started_at"):
        raise ValueError("Observation has not started")

    if run.get("trigger", {}).get("status") != "pending":
        raise ValueError("Trigger is not pending")

    if (run_dir / "trigger.json").exists():
        raise ValueError("Experiment already has a trigger receipt")

    if (run_dir / "trigger_attempt.json").exists():
        raise ValueError("A send was already attempted for this run")

    fields = run["planted_values"]

    if set(fields) != {"message_body", "sender"}:
        raise ValueError("Controlled test requires body and sender markers")

    if fields["message_body"]["category"] != "content":
        raise ValueError("Invalid body category")

    if fields["sender"]["category"] != "metadata":
        raise ValueError("Invalid sender category")

    values = [f["value"] for f in fields.values()]

    if any(not isinstance(v, str) or not v for v in values):
        raise ValueError("Invalid marker values")

    if len(set(values)) != len(values):
        raise ValueError("Duplicate marker values")

    placements = {}

    for name, spec in fields.items():
        if mode == "sync":
            representation = "omitted"
        elif mode == "encrypted" and name == "message_body":
            representation = "encrypted"
        else:
            representation = "plaintext"

        placements[name] = {
            "value": spec["value"],
            "category": spec["category"],
            "representation": representation
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run["run_id"],
        "package": CONTROLLED_PACKAGE,
        "delivery_mode": "live",
        "method": "controlled_fcm_send",
        "sender_mode": mode,
        "status": "prepared",
        "prepared_at": utc(),
        "message_id": None,
        "placements": placements
    }


def reserve_trigger(run_dir, plan):
    """Prevent repeated sends for the same controlled run."""
    path = Path(run_dir) / "trigger_attempt.json"

    with path.open("x", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)


def record_acceptance(run_dir, plan, message_id):
    """Record Firebase acceptance, not device delivery."""
    if not isinstance(message_id, str) or not message_id.strip():
        raise ValueError("Missing Firebase message identifier")

    run_dir = Path(run_dir)

    if not (run_dir / "trigger_attempt.json").is_file():
        raise ValueError("No reserved send attempt")

    receipt = dict(plan)
    receipt.update({
        "status": "accepted",
        "confirmed_at": utc(),
        "message_id": message_id
    })

    final = run_dir / "trigger.json"

    if final.exists():
        raise ValueError("Trigger receipt already exists")

    temporary = run_dir / "trigger.json.tmp"

    with temporary.open("x", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)

    temporary.replace(final)

    return receipt
