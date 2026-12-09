"""Experiment outcomes that are independent of the collection evidence schema."""

import json
from pathlib import Path

from .events import utc
from .file_inventory import inspection_command, inventory
from .html_report import render_attempt
from .summary import build_summary


STAGES = {
    "host_preparation": ("host_preparation_failed", "Install approved host prerequisites and rerun setup.ps1 -HostOnly."),
    "emulator_provisioning": ("emulator_provisioning_failed", "Review the SDK, managed AVD settings, and setup diagnostics."),
    "emulator_startup": ("device_unavailable", "Inspect the selected emulator's startup logs before retrying."),
    "static_analysis": ("static_analysis_failed", "Verify the input is a readable base APK."),
    "environment": ("device_unavailable", "Run audit.ps1 to prepare or resume the selected managed emulator."),
    "compatibility": (
        "apk_incompatible",
        "Review the APK's declared requirements. For an emulator-incompatible ARM64 APK, "
        "consider an authorized already-rooted ARM64 research phone.",
    ),
    "installation": ("apk_installation_failed", "Check the APK and installed package identity before retrying."),
    "onboarding": ("onboarding_blocked", "Resolve the application setup barrier before starting another observation."),
    "instrumentation": ("instrumentation_failed", "Check Frida and listener readiness, then retry the experiment."),
    "observation": ("observation_failed", "Review the saved collection diagnostics and repeat if authorized."),
    "reporting": ("reporting_failed", "Keep the evidence and rebuild the report with auditor.report."),
}


def finish_attempt(output, record, *, status=None, error=None, fallback_report=False, run_dir=None):
    """Write an attempt record and, when needed, a local diagnostic report."""
    default, next_action = STAGES[record["stage"]]
    record.update(
        status=status or default,
        finished_at=utc(),
        next_action=None if status == "completed" else next_action,
    )
    if error is not None:
        record["diagnostics"] = [str(error)]
    temporary = output / "attempt.json.tmp"
    temporary.write_text(json.dumps(record, indent=2), encoding="utf-8")
    temporary.replace(output / "attempt.json")
    if fallback_report and record["mode"] != "static":
        static = output / "static.json"
        summary = build_summary([], [static]) if static.is_file() else {}
        summary["file_inventory"] = inventory(
            output, mode=("synthetic" if record["mode"] == "synthetic" else "live"),
            run_dir=run_dir, run_id=record["run_id"]
        )
        summary["inspection_command"] = inspection_command(run_dir, record["run_id"])
        html = render_attempt(summary, record)
        (output / "dynamic_report.html").write_text(html, encoding="utf-8")


def load_attempt(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))
