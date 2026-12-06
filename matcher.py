"""Matcher: reads Disha's run folders and gives each run a verdict label.

Each run folder (runs/<run_id>/) holds:
    run.json             metadata: package, marker (planted value), status, coverage
    fcm.jsonl            FCM payloads caught by Frida (payload.extras) + hook lifecycle
    notifications.jsonl  alerts shown on screen (title, text, bigText, subText, textLines)

Labels:
    Confirmed exposure    live run, marker found in the real FCM payload
    Potential exposure    synthetic run, marker shown unchanged in the alert
    No exposure observed  collection worked, marker not found where it counts
    Inconclusive          collection failed or is incomplete (never counted as safe)

Usage:
    python matcher.py runs/<run_id> [runs/<run_id> ...] [--out results/]
"""
import argparse
import base64
import json
import sys
import urllib.parse
from pathlib import Path

ALERT_FIELDS = ("title", "text", "bigText", "subText", "textLines")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                rows.append({"event": "unreadable_line"})
    return rows


def marker_forms(marker: str) -> dict[str, str]:
    """The marker as sent, plus common ways an app might encode it."""
    return {
        "plain": marker,
        "lowercase": marker.lower(),
        "base64": base64.b64encode(marker.encode()).decode(),
        "url_encoded": urllib.parse.quote(marker),
    }


def find_marker(values: dict, marker: str) -> list[str]:
    """Return 'field (form)' for every field whose value contains the marker."""
    hits = []
    forms = marker_forms(marker)
    for field, value in values.items():
        text = json.dumps(value) if not isinstance(value, str) else value
        for form_name, form in forms.items():
            if form and form in text:
                hits.append(field if form_name == "plain" else f"{field} ({form_name})")
                break
    return hits


def check_collection(run: dict, fcm: list[dict], notes: list[dict]) -> list[str]:
    """Reasons this run can't be trusted. Empty list = collection worked."""
    problems = []
    if not run:
        return ["run.json missing or unreadable"]
    if not run.get("marker"):
        problems.append("no marker recorded in run.json")
    if run.get("errors"):
        problems.append(f"collector errors: {run['errors']}")
    if run.get("coverage_gap"):
        problems.append("coverage gap: a collector was not watching for part of the run")
    if run.get("both_collectors_ready") is False:
        problems.append("one collector never became ready")
    fcm_events = {e.get("event") for e in fcm}
    note_events = {e.get("event") for e in notes}
    if "hook_ready" not in fcm_events:
        problems.append("Frida hook never reported ready")
    if "listener_ready" not in note_events:
        problems.append("notification listener never reported ready")
    if "observation_finished" not in fcm_events:
        problems.append("observation did not finish (run cut short?)")
    if "fcm_payload" not in fcm_events and "notification_posted" not in note_events:
        problems.append("nothing arrived: no FCM payload and no alert within the window")
    return problems


def match_run(run_dir: Path) -> dict:
    run_file = run_dir / "run.json"
    try:
        run = json.loads(run_file.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        run = {}
    fcm = read_jsonl(run_dir / "fcm.jsonl")
    notes = read_jsonl(run_dir / "notifications.jsonl")

    marker = run.get("marker", "")
    notes_out = []
    # Older runs have no delivery_mode yet; they were all real pushes.
    delivery_mode = run.get("delivery_mode")
    if delivery_mode is None:
        delivery_mode = "live"
        notes_out.append("delivery_mode missing in run.json; assumed live")
    app_state = run.get("app_state", "unknown")

    payload_hits, alert_hits = [], []
    collector_said_found = False
    for e in fcm:
        if e.get("event") == "fcm_payload":
            extras = (e.get("payload") or {}).get("extras") or {}
            payload_hits += find_marker(extras, marker) if marker else []
            collector_said_found |= bool(e.get("marker_found"))
    for e in notes:
        if e.get("event") == "notification_posted":
            alert_hits += find_marker({f: e.get(f) for f in ALERT_FIELDS if e.get(f)}, marker) if marker else []

    payload_hits = sorted(set(payload_hits))
    alert_hits = sorted(set(alert_hits))
    if collector_said_found and not payload_hits:
        notes_out.append("collector says marker_found but matcher did not find it; check by hand")

    problems = check_collection(run, fcm, notes)
    if problems:
        label = "Inconclusive"
    elif delivery_mode == "live" and payload_hits:
        label = "Confirmed exposure"
    elif delivery_mode == "synthetic" and alert_hits:
        label = "Potential exposure"
    elif delivery_mode not in ("live", "synthetic"):
        label = "Inconclusive"
        problems = [f"unknown delivery_mode '{delivery_mode}' (expected live or synthetic)"]
    else:
        label = "No exposure observed"
        if delivery_mode == "live" and alert_hits:
            notes_out.append("marker shown in the alert but not in the FCM payload: app likely fetched it separately")

    return {
        "run_id": run.get("run_id", run_dir.name),
        "package": run.get("package"),
        "app_version": (run.get("environment") or {}).get("app_version"),
        "delivery_mode": delivery_mode,
        "app_state": app_state,
        "marker": marker,
        "label": label,
        "marker_in_payload": payload_hits,
        "marker_in_alert": alert_hits,
        "fcm_payloads": sum(e.get("event") == "fcm_payload" for e in fcm),
        "alerts": sum(e.get("event") == "notification_posted" for e in notes),
        "problems": problems,
        "notes": notes_out,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", nargs="+", type=Path, help="one or more runs/<run_id> folders")
    parser.add_argument("--out", type=Path, default=Path("results"), help="output folder (default: results/)")
    args = parser.parse_args()

    for run_dir in args.runs:
        if not run_dir.is_dir():
            print(f"skip {run_dir}: not a folder", file=sys.stderr)
            continue
        result = match_run(run_dir)
        out_dir = args.out / (result["package"] or "unknown") / "matches"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{result['run_id']}.json").write_text(json.dumps(result, indent=2))
        where = ", ".join([f"payload:{h}" for h in result["marker_in_payload"]] +
                          [f"alert:{h}" for h in result["marker_in_alert"]]) or "-"
        print(f"{result['run_id']}  {result['package']}  {result['delivery_mode']}/{result['app_state']}  "
              f"{result['label']}  (found in: {where})")
        for p in result["problems"]:
            print(f"    problem: {p}")
        for n in result["notes"]:
            print(f"    note: {n}")


if __name__ == "__main__":
    main()
