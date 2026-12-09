"""Read-only loading of experiment evidence with record provenance.

The runtime pipeline writes evidence files into a run folder. This module
reads them without connecting to a device and without modifying them, and
keeps the original file name and line number of every JSONL record so that
later findings can point back to the exact record that caused them.

Nothing here decides a verdict. It only reports what was found on disk and
which records could not be read.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path


# Files the runtime may write into a run folder. Not every run has every file.
JSONL_FILES = (
    "fcm.jsonl",
    "notifications.jsonl",
    "synthetic_events.jsonl",
)

JSON_FILES = (
    "run.json",
    "trigger.json",
    "injection.json",
    "metadata_validation.json",
    "scenario.json",
)


@dataclass(frozen=True)
class EvidenceRecord:
    """One JSONL line and where it came from."""

    source_file: str
    line_number: int
    data: object
    error: str | None = None

    @property
    def readable(self):
        return self.error is None


@dataclass(frozen=True)
class EvidenceIssue:
    """A problem found while reading evidence (not a privacy finding)."""

    code: str
    source_file: str
    message: str
    line_number: int | None = None

    def to_dict(self):
        return {
            "code": self.code,
            "source_file": self.source_file,
            "line_number": self.line_number,
            "message": self.message,
        }


@dataclass
class RunEvidence:
    run_dir: Path
    run: dict | None
    documents: dict = field(default_factory=dict)
    records: dict = field(default_factory=dict)
    present_files: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    def rows(self, name):
        """Plain record list in the matcher's historical format.

        Matches matcher.read_jsonl: invalid JSON becomes
        {"event": "unreadable_line"} and valid non-object JSON is kept
        as parsed, so existing evaluators behave the same.
        """
        return [
            {"event": "unreadable_line"} if record.data is None
            else record.data
            for record in self.records.get(name, [])
        ]

    def summary(self):
        """JSON-safe description of what was loaded. Contains no values."""
        return {
            "run_dir": self.run_dir.name,
            "run_json_readable": isinstance(self.run, dict),
            "schema_version": (
                self.run.get("schema_version")
                if isinstance(self.run, dict) else None
            ),
            "present_files": sorted(self.present_files),
            "record_counts": {
                name: len(rows) for name, rows in sorted(self.records.items())
            },
            "issues": [issue.to_dict() for issue in self.issues],
        }


def read_jsonl_records(path):
    """Read a JSONL file, keeping 1-based line numbers.

    Blank lines are skipped but still counted, so line numbers match what
    a text editor shows. Unreadable lines are kept as records with an error
    instead of being dropped.
    """
    path = Path(path)
    records = []

    text = path.read_text(encoding="utf-8-sig")

    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            records.append(EvidenceRecord(
                path.name, number, None, f"invalid JSON ({exc.msg})"
            ))
            continue

        if not isinstance(data, dict):
            # Keep the parsed value so callers see exactly what was there.
            records.append(EvidenceRecord(
                path.name, number, data, "record is not a JSON object"
            ))
            continue

        records.append(EvidenceRecord(path.name, number, data))

    return records


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig")), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON ({exc.msg})"
    except UnicodeDecodeError:
        return None, "file is not UTF-8 text"


def load_run(run_dir):
    """Load every known evidence file in a run folder. Never writes."""
    run_dir = Path(run_dir)
    evidence = RunEvidence(run_dir=run_dir, run=None)

    if not run_dir.is_dir():
        evidence.issues.append(EvidenceIssue(
            "run_dir_missing", run_dir.name, "Run folder does not exist"
        ))
        return evidence

    for name in JSON_FILES:
        path = run_dir / name

        if not path.is_file():
            continue

        evidence.present_files.append(name)
        data, error = _read_json(path)

        if error:
            evidence.issues.append(EvidenceIssue("unreadable_json", name, error))
        elif not isinstance(data, dict):
            evidence.issues.append(EvidenceIssue(
                "unreadable_json", name, "top level is not a JSON object"
            ))
        else:
            evidence.documents[name] = data

    evidence.run = evidence.documents.get("run.json")

    if "run.json" not in evidence.present_files:
        evidence.issues.append(EvidenceIssue(
            "run_json_missing", "run.json", "run.json is missing"
        ))

    for name in JSONL_FILES:
        path = run_dir / name

        if not path.is_file():
            continue

        evidence.present_files.append(name)

        try:
            records = read_jsonl_records(path)
        except UnicodeDecodeError:
            evidence.issues.append(EvidenceIssue(
                "unreadable_jsonl", name, "file is not UTF-8 text"
            ))
            continue

        evidence.records[name] = records

        for record in records:
            if not record.readable:
                evidence.issues.append(EvidenceIssue(
                    "unreadable_record", name, record.error,
                    record.line_number
                ))

    return evidence
