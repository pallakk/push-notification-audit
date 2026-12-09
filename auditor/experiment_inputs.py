"""Researcher-defined experimental inputs (analysis-side, private).

Version 3 run.json requires a generated message_body marker. Apps without
a message-composition screen (calendar, health, finance, dating) need
other values. Rather than silently changing schema v3, the analysis reads
an optional private inputs file kept next to the run:

    runs/<run_id>/experiment_inputs.json   (or .yaml / .yml)

Example (all values fictional):

    {
      "inputs_schema_version": 1,
      "run_id": "<run id>",
      "package": "com.example.calendar",
      "scenario": "private_appointment",
      "description": "We created a private appointment in a test account
                      and waited for the reminder notification.",
      "sensitive_fields": {
        "appointment_title": {
          "value": "Appointment with Dr. Pancakes",
          "category": "health",
          "match_policy": "exact_text",
          "entry_status": "confirmed_entered"
        },
        "appointment_date": {
          "value": "2027-01-17", "category": "health",
          "match_policy": "typed_date",
          "expected_field_path": ["payload", "extras", "date"]
        }
      },
      "expected_metadata": {
        "sender_account": {
          "value": "<controlled test-account identifier>",
          "semantic_category": "personal_identity"
        }
      }
    }

All values in this file are treated as private. A value appears in a
shareable report only when it is a generated audit marker or the field
sets "shareable": true.
"""

import json
from pathlib import Path

from .typed_match import MATCH_POLICIES, SEMANTIC_CATEGORIES

INPUTS_SCHEMA_VERSION = 1
FILENAMES = ("experiment_inputs.json", "experiment_inputs.yaml", "experiment_inputs.yml")
ENTRY_STATUSES = {"planned", "confirmed_entered"}
NAME_PATTERN = __import__("re").compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class InputsError(ValueError):
    pass


def find_inputs(run_dir):
    for name in FILENAMES:
        path = Path(run_dir) / name
        if path.is_file():
            return path
    return None


def read_inputs_document(path):
    """Read private input configuration without displaying YAML source text."""
    text = Path(path).read_text(encoding="utf-8-sig")
    if Path(path).suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:
            raise InputsError("PyYAML is needed to read YAML inputs") from exc
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise InputsError("Invalid YAML input document") from exc
    return json.loads(text)


def _field_path(value, where):
    if value is None:
        return None
    if (
        not isinstance(value, list) or not value
        or not all(isinstance(p, (str, int)) and not isinstance(p, bool) for p in value)
    ):
        raise InputsError(f"{where}: expected_field_path must be a list of keys")
    return list(value)


def validate_inputs(data, run):
    """Validate an inputs document against its run. Returns a clean copy."""
    if not isinstance(data, dict):
        raise InputsError("Inputs must be an object")
    if data.get("inputs_schema_version") != INPUTS_SCHEMA_VERSION:
        raise InputsError("Unsupported inputs_schema_version")
    if data.get("run_id") != run.get("run_id") or data.get("package") != run.get("package"):
        raise InputsError("Inputs belong to a different run or package")

    fields = data.get("sensitive_fields")
    if not isinstance(fields, dict) or (not fields and not data.get("expected_metadata")):
        raise InputsError("Provide sensitive fields or independently known metadata")

    clean_fields = {}
    for name, spec in fields.items():
        where = f"sensitive_fields.{name}"
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
            raise InputsError(f"Invalid field name: {name!r}")
        if not isinstance(spec, dict):
            raise InputsError(f"{where} must be an object")
        policy = spec.get("match_policy")
        if policy not in MATCH_POLICIES:
            raise InputsError(f"{where}: unknown match_policy {policy!r}")
        category = spec.get("category", "unknown")
        if category not in SEMANTIC_CATEGORIES:
            raise InputsError(f"{where}: unknown category {category!r}")
        value = spec.get("value")
        if policy == "structured":
            if not isinstance(value, dict) or not value:
                raise InputsError(f"{where}: structured value must be a nonempty object")
        elif policy == "typed_numeric":
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise InputsError(f"{where}: numeric value required")
        elif not isinstance(value, str) or not value.strip():
            raise InputsError(f"{where}: nonempty text value required")
        status = spec.get("entry_status", "planned")
        if status not in ENTRY_STATUSES:
            raise InputsError(f"{where}: unknown entry_status {status!r}")
        provenance = spec.get("entry_provenance", "not_confirmed")
        if provenance not in {
            "not_confirmed", "researcher_reported_current",
            "researcher_reported_prior", "independently_verified",
        }:
            raise InputsError(f"{where}: unknown entry_provenance {provenance!r}")
        clean_fields[name] = {
            "value": value,
            "category": category,
            "match_policy": policy,
            "entry_status": status,
            "entry_provenance": provenance,
            "expected_field_path": _field_path(spec.get("expected_field_path"), where),
            "shareable": spec.get("shareable") is True,
        }

    metadata = data.get("expected_metadata") or {}
    if not isinstance(metadata, dict):
        raise InputsError("expected_metadata must be an object")
    clean_metadata = {}
    for name, spec in metadata.items():
        where = f"expected_metadata.{name}"
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
            raise InputsError(f"Invalid metadata name: {name!r}")
        if not isinstance(spec, dict) or not isinstance(spec.get("value"), str) \
                or not spec["value"].strip():
            raise InputsError(f"{where}: nonempty text value required")
        category = spec.get("semantic_category", "unknown")
        if category not in SEMANTIC_CATEGORIES:
            raise InputsError(f"{where}: unknown semantic_category {category!r}")
        clean_metadata[name] = {
            "value": spec["value"],
            "semantic_category": category,
            "expected_field_path": _field_path(spec.get("expected_field_path"), where),
        }

    description = data.get("description")
    return {
        "inputs_schema_version": INPUTS_SCHEMA_VERSION,
        "scenario": data.get("scenario") if isinstance(data.get("scenario"), str) else None,
        "description": description if isinstance(description, str) else None,
        "sensitive_fields": clean_fields,
        "expected_metadata": clean_metadata,
    }


def load_inputs(path, run):
    try:
        data = read_inputs_document(path)
    except (OSError, ValueError) as exc:
        raise InputsError(f"Inputs file could not be read: {exc}") from exc
    return validate_inputs(data, run)
