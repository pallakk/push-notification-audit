"""Describe report artifacts without revealing host paths or captured values."""

import os
import re
from pathlib import Path
from urllib.parse import quote

from .experiment_inputs import find_inputs

REPO = Path(__file__).resolve().parents[1]

ARTIFACTS = {
    "static_report.html": ("Standalone APK code-analysis report", "Review before sharing"),
    "dynamic_report.html": ("Standalone runtime experiment report", "Review before sharing"),
    "static.json": ("APK identity, candidate keys, and static code references", "Review before sharing"),
    "run.json": ("Experiment configuration, timing, collector status, and errors", "Private evidence"),
    "fcm.jsonl": ("Actual captured Firebase SDK payloads, Bundle candidates, and hook events", "Private evidence"),
    "notifications.jsonl": ("Android notification callbacks and listener lifecycle", "Private evidence"),
    "synthetic_events.jsonl": ("Local synthetic observation and collector events", "Private evidence"),
    "injection.json": ("Receipt for local synthetic input", "Private evidence"),
    "trigger.json": ("Controlled sender acceptance receipt, when used", "Private evidence"),
    "metadata_validation.json": ("Independently supplied expectations and metadata verification results", "Private evidence"),
    "experiment_inputs": ("Researcher-defined test values and metadata expectations", "Private evidence"),
    "evidence_check.json": ("Evidence validation and record readability checks", "Review before sharing"),
    "attempt.json": ("Audit outcome and local failure diagnostics", "Private"),
    "findings.json": ("Structured, redacted findings and evidence references", "Review before sharing"),
    "manifest.json": ("SHA-256 integrity checks for the recorded evidence", "Review before sharing"),
    "manifest_private.json": ("Integrity checks including local private inputs and paths", "Private"),
    "developer_report.html": ("Interactive inspection of raw payloads and notification records", "Private"),
}


def evidence_location(run_dir, run_id):
    """Only disclose canonical repo-relative run locations to report readers."""
    if run_dir and re.fullmatch(r"\d{8}T\d{6}Z_[a-f0-9]{10}", str(run_id)):
        path = Path(run_dir)
        if path.name == run_id and path.parent.name == "runs":
            return f"runs/{run_id}"
    if run_dir:
        try:
            relative = Path(run_dir).resolve().relative_to(REPO)
        except ValueError:
            pass
        else:
            if relative.parts[:2] == ("tests", "fixtures"):
                return relative.as_posix()
    return "selected evidence folder"


def inventory(out, *, mode, run_dir=None, run_id=None, static_path=None,
              inputs_path=None, evidence_check_path=None, private_dir=None):
    """List applicable files and their observed state when rendering the report."""
    out = Path(out)
    files = []

    dynamic = mode in {"live", "synthetic"}

    def add(name, path, location, missing):
        purpose, privacy = ARTIFACTS[name]
        exists = path is not None and path.is_file()
        planned_output = (
            (name == "static_report.html" and static_path.is_file())
            or (name == "dynamic_report.html" and mode in {"live", "synthetic"})
        )
        item = {
            "filename": name, "location": location, "purpose": purpose, "privacy": privacy,
            "status": "Available" if exists or planned_output else missing,
        }
        if exists:
            try:
                relative = Path(os.path.relpath(path, start=out)).as_posix()
            except ValueError:
                # Windows files on another volume have no relative path.
                item["status"] = "Available locally (separate volume)"
            else:
                item["href"] = "./" + quote(relative)
        files.append(item)

    static_path = Path(static_path) if static_path else out / "static.json"
    location = "static.json" if static_path.parent == out else "selected static input"
    if location == "selected static input":
        try:
            relative = static_path.resolve().relative_to(REPO)
        except ValueError:
            pass
        else:
            if relative.parts[:2] in (("tests", "fixtures"), ("results", "unified")):
                location = relative.as_posix()
    if not dynamic or static_path.is_file():
        add("static.json", static_path, location, "Unavailable")
    if not dynamic or (out / "static_report.html").is_file():
        add("static_report.html", out / "static_report.html", "static_report.html", "Unavailable")
    if (out / "attempt.json").is_file():
        add("attempt.json", out / "attempt.json", "attempt.json", "Unavailable")
    if dynamic:
        evidence = evidence_location(run_dir, run_id)
        names = ["run.json", "notifications.jsonl"]
        names += ["fcm.jsonl"] if mode == "live" else ["synthetic_events.jsonl", "injection.json"]
        if mode == "live" and run_dir and (Path(run_dir) / "trigger.json").is_file():
            names.append("trigger.json")
        if mode == "live" and run_dir and (Path(run_dir) / "metadata_validation.json").is_file():
            names.append("metadata_validation.json")
        if run_dir and Path(run_dir).is_dir():
            for name in names:
                add(name, Path(run_dir) / name, f"{evidence}/{name}", "Unavailable")
        inputs = Path(inputs_path) if inputs_path else find_inputs(run_dir) if run_dir else None
        if mode == "live" and inputs and inputs.is_file():
            add("experiment_inputs", inputs, inputs.name, "Unavailable")
            files[-1]["filename"] = inputs.name
            files[-1]["artifact"] = "experiment_inputs"
        validation = Path(evidence_check_path) if evidence_check_path else out / "evidence_check.json"
        if validation.is_file():
            add("evidence_check.json", validation, "evidence_check.json", "Unavailable")
        for name in ("findings.json", "manifest.json"):
            if (out / name).is_file():
                add(name, out / name, name, "Unavailable")
        private_out = Path(private_dir) if private_dir is not None else out
        private_prefix = f"{evidence}/" if private_out != out else ""
        if (private_out / "developer_report.html").is_file() or (run_dir and (Path(run_dir) / "run.json").is_file()):
            add("developer_report.html", private_out / "developer_report.html", private_prefix + "developer_report.html",
                "Optional · not generated")
        add("dynamic_report.html", out / "dynamic_report.html", "dynamic_report.html",
            "Unavailable")
        if (private_out / "manifest_private.json").is_file():
            add("manifest_private.json", private_out / "manifest_private.json",
                private_prefix + "manifest_private.json", "Unavailable")
    return files


def inspection_command(run_dir, run_id):
    if not run_dir or not (Path(run_dir) / "run.json").is_file():
        return None
    source = evidence_location(run_dir, run_id)
    if source == "selected evidence folder":
        source = "path/to/run-folder"
    return f'python -m auditor.report --run "{source}" --out reports/private-review --private'
