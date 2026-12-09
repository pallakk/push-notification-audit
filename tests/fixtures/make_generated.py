"""Regenerate the generated test fixtures in tests/fixtures/generated/.

GENERATED TEST DATA. Every value here is invented. Nothing was captured
from a real device, app or account. Do not present these files as
empirical evidence.

Usage (from the repository root):
    python tests/fixtures/make_generated.py
"""

import json
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "generated"

LABEL = "generated_test_data"
PACKAGE = "com.example.chat"
APK_SHA = "0" * 63 + "1"          # obviously fake digest
APK_SET_SHA = "0" * 63 + "2"
MARKER = "The purple penguin stole my pancakes. [AUDIT-BODY-0123456789ABCDEF]"
RECEIVE = "com.google.android.c2dm.intent.RECEIVE"

# The device clock runs 3.5 s ahead of the host clock in every fixture.
# Run boundaries and SDK payloads use host time; notifications use device time.
DEVICE_CLOCK_OFFSET = 3.5


def run_json(run_id):
    return {
        "fixture_origin": LABEL,
        "schema_version": 3,
        "run_id": run_id,
        "package": PACKAGE,
        "delivery_mode": "live",
        "scenario": "generated_private_message",
        "app_state": "background",
        "app_state_verified": True,
        "marker": MARKER,
        "planted_value": MARKER,
        "planted_values": {
            "message_body": {
                "value": MARKER,
                "category": "content",
                "placement_status": "planned",
            }
        },
        "trigger": {
            "status": "pending",
            "confirmed_at": None,
            "method": None,
            "message_id": None,
        },
        "status": "fcm_observed",
        "errors": [],
        "coverage_gap": False,
        "both_collectors_ready": True,
        "device_clock_offset_seconds": DEVICE_CLOCK_OFFSET,
        "observation_started_at": "2026-01-01T12:00:00+00:00",
        "finished_at": "2026-01-01T12:01:05+00:00",
        "environment": {
            "app_version": "1.0.0-fixture",
            "base_apk_sha256": APK_SHA,
            "apk_set_sha256": APK_SET_SHA,
        },
    }


def event(run_id, kind, ts, **fields):
    return {
        "timestamp": ts,
        "run_id": run_id,
        "package": PACKAGE,
        "event": kind,
        **fields,
    }


def sdk_payload(run_id, extras, ts="2026-01-01T12:00:20+00:00"):
    return event(
        run_id, "fcm_payload", ts,
        delivery_mode="live",
        instrumentation_source="firebase_sdk_handle_intent",
        payload={"action": RECEIVE, "extras": extras},
    )


def fcm_rows(run_id, extras):
    return [
        event(run_id, "hook_ready", "2026-01-01T11:59:58+00:00"),
        sdk_payload(run_id, extras),
        event(run_id, "observation_finished", "2026-01-01T12:01:00+00:00"),
    ]


def notification_rows(run_id, text):
    return [
        # Device clock: host 11:59:59 and 12:00:21 plus the 3.5 s offset.
        event(run_id, "listener_ready", "2026-01-01T12:00:02.500000+00:00"),
        event(run_id, "notification_posted", "2026-01-01T12:00:24.500000+00:00",
              title="Fixture Sender", text=text, key="0|com.example.chat|1"),
    ]


def write_jsonl(path, rows, extra_lines=()):
    lines = [json.dumps(row) for row in rows]
    for index, line in extra_lines:
        lines.insert(index, line)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_run(name, run, fcm, notes, fcm_extra_lines=()):
    folder = ROOT / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "run.json").write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")
    write_jsonl(folder / "fcm.jsonl", fcm, fcm_extra_lines)
    write_jsonl(folder / "notifications.jsonl", notes)


def main():
    leaky_extras = {
        "google.message_id": "0:fixture-message-1",
        "message_content": MARKER,
        "channel_id": "fixture-channel-1",
    }

    # 1. Confirmed exposure: exact marker in the SDK payload, all checks pass.
    rid = "fixture_third_party_confirmed"
    write_run(rid, run_json(rid), fcm_rows(rid, leaky_extras),
              notification_rows(rid, MARKER))

    # 2. Inconclusive: payload arrived but the marker is not in it.
    rid = "fixture_third_party_no_marker"
    write_run(rid, run_json(rid),
              fcm_rows(rid, {"google.message_id": "0:fixture-message-2",
                             "event_id": "opaque-fixture-id"}),
              notification_rows(rid, "You have a new message"))

    # 3. Malformed evidence: confirmed payload plus one broken line (line 3)
    #    and one non-object line (line 5). Positive evidence must survive,
    #    but measurement quality must drop to partial.
    rid = "fixture_malformed_evidence"
    write_run(rid, run_json(rid), fcm_rows(rid, deepcopy(leaky_extras)),
              notification_rows(rid, MARKER),
              fcm_extra_lines=[(2, '{"event": "fcm_payload", "trunc'),
                               (4, '["not", "an", "object"]')])

    static = {
        "fixture_origin": LABEL,
        "app": PACKAGE,
        "version": "1.0.0-fixture",
        "apk_sha256": APK_SHA,
        "handler_classes": ["Lcom/example/chat/PushService;"],
        "keys": [
            {"key": "channel_id", "found_in": "Lcom/example/chat/PushService; onMessageReceived"},
            {"key": "message_content", "found_in": "Lcom/example/chat/PushService; onMessageReceived"},
            {"key": "sender_name", "found_in": "Lcom/example/chat/Payload$$serializer;"},
        ],
        "uses_decryption": False,
        "decryption_evidence": [],
        "network_call_in_handler": False,
        "network_evidence": [],
        "fake_payloads": [],
        "notes": [],
    }
    (ROOT / "static_example_chat.json").write_text(
        json.dumps(static, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
