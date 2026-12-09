"""Evidence integrity and reproducibility manifests.

A manifest records exactly which files produced a report, with SHA-256
checksums computed from the files. Checksums show whether files still
match the manifest; they do not prove an experiment was performed
authentically.

Usage:
    python -m auditor.manifest verify <manifest.json> <run_dir> [--static FILE]
"""

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .correlation import NOTIFICATION_CLOCK_TOLERANCE_SECONDS
from .evidence import JSON_FILES, JSONL_FILES
from .experiment_inputs import FILENAMES as INPUT_FILENAMES
from .typed_match import DISTINCTIVE_BITS

MANIFEST_SCHEMA_VERSION = 1
AUDITOR_VERSION = "0.2.0-dev"
REPO = Path(__file__).resolve().parent.parent

EVIDENCE_FILES = tuple(JSON_FILES) + tuple(JSONL_FILES) + ("maestro.log",)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit():
    """Commit of the auditor code, or None if git is unavailable."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True,
            text=True, timeout=5, check=True)
        commit = result.stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO,
            capture_output=True, text=True, timeout=5).stdout.strip()
        return commit + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return None


def _entry(path, name, role):
    return {"path": name, "role": role, "sha256": sha256_file(path),
            "bytes": Path(path).stat().st_size}


def build_manifest(run_dir, *, static_path=None, inputs_path=None,
                   annotations_path=None, private=False):
    run_dir = Path(run_dir)
    try:
        run = json.loads((run_dir / "run.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        run = {}
    env = run.get("environment") or {}

    files = [
        _entry(run_dir / name, name, "evidence")
        for name in EVIDENCE_FILES if (run_dir / name).is_file()
    ]
    if static_path:
        files.append(_entry(static_path, Path(static_path).name, "static_analysis"))

    if private:
        inputs = Path(inputs_path) if inputs_path else next(
            (run_dir / n for n in INPUT_FILENAMES if (run_dir / n).is_file()), None)
        if inputs and inputs.is_file():
            files.append(_entry(inputs, inputs.name, "experiment_inputs_private"))
        if annotations_path:
            files.append(_entry(annotations_path, Path(annotations_path).name,
                                "annotations"))

    from .report_model import MODEL_SCHEMA_VERSION
    manifest = {
        "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_kind": "private" if private else "shareable",
        "run_id": run.get("run_id"),
        "evidence_schema_version": run.get("schema_version"),
        "report_schema_version": MODEL_SCHEMA_VERSION,
        "auditor_version": AUDITOR_VERSION,
        "git_commit": git_commit(),
        "package": run.get("package"),
        "app_version": env.get("app_version"),
        "base_apk_sha256": env.get("base_apk_sha256"),
        "apk_set_sha256": env.get("apk_set_sha256"),
        "evidence_origin": run.get("fixture_origin") or "original",
        "experiment_configuration": {
            "scenario": run.get("scenario"),
            "delivery_mode": run.get("delivery_mode"),
            "app_state_requested": run.get("app_state_requested") or run.get("app_state"),
            "observe_seconds": run.get("observe_seconds"),
        },
        "analysis_configuration": {
            "notification_clock_tolerance_seconds": NOTIFICATION_CLOCK_TOLERANCE_SECONDS,
            "distinctive_value_bits": DISTINCTIVE_BITS,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": files,
        "note": "Checksums show whether files match this manifest. They do not "
                "prove that the experiment was performed authentically.",
    }
    if private:
        manifest["local_paths"] = {
            "run_dir": str(run_dir.resolve()),
            "static": str(Path(static_path).resolve()) if static_path else None,
        }
    return manifest


def verify_manifest(manifest, run_dir, static_path=None):
    """Return a list of differences between the manifest and files on disk."""
    run_dir = Path(run_dir)
    problems = []
    listed = set()
    for entry in manifest.get("files", []):
        if entry["role"] == "static_analysis":
            path = Path(static_path) if static_path else None
        else:
            path = run_dir / entry["path"]
            listed.add(entry["path"])
        if path is None:
            problems.append({"path": entry["path"], "problem": "not_checked_no_path_given"})
        elif not path.is_file():
            problems.append({"path": entry["path"], "problem": "missing"})
        elif sha256_file(path) != entry["sha256"]:
            problems.append({"path": entry["path"], "problem": "modified"})
    for name in EVIDENCE_FILES:
        if (run_dir / name).is_file() and name not in listed:
            problems.append({"path": name, "problem": "not_in_manifest"})
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("manifest", type=Path)
    verify.add_argument("run_dir", type=Path)
    verify.add_argument("--static", type=Path)
    args = parser.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    problems = verify_manifest(manifest, args.run_dir, args.static)
    if not problems:
        print(f"[PASS] {len(manifest['files'])} files match the manifest")
        return 0
    for p in problems:
        print(f"[CHANGED] {p['path']}: {p['problem']}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
