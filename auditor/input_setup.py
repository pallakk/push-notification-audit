"""Prepare optional private experimental inputs before collection starts."""

import getpass
import json
import sys
from pathlib import Path

from .experiment_inputs import InputsError, read_inputs_document, validate_inputs
from .typed_match import MATCH_POLICIES, SEMANTIC_CATEGORIES


def prepare_inputs(path, interactive, package, run_id):
    identity = {"package": package, "run_id": run_id}
    if path:
        try:
            data = read_inputs_document(Path(path))
        except (OSError, ValueError) as exc:
            raise InputsError("Could not read the private input configuration") from exc
        if not isinstance(data, dict):
            raise InputsError("The private input configuration must contain an object")
        data = dict(data)
        for key, value in identity.items():
            data.setdefault(key, value)
    elif interactive:
        if not sys.stdin.isatty():
            raise InputsError("Private interactive inputs require an interactive terminal. Use a private inputs file instead.")
        data = {**identity, "inputs_schema_version": 1, "sensitive_fields": {}, "expected_metadata": {}}
        print("[INPUTS] Optional private test values. Enter a blank field name when done.")
        for _ in range(50):
            name = input("Field name: ").strip()
            if not name:
                break
            category = input("Category (blank for unknown): ").strip() or "unknown"
            kind = input("Type [text/date/number/structured/verified metadata]: ").strip().lower()
            if category not in SEMANTIC_CATEGORIES:
                raise InputsError("Unknown sensitive field category. See docs/ANALYSIS_V2.md.")
            value = getpass.getpass("Private test value: ")
            if kind == "verified metadata":
                data["expected_metadata"][name] = {"value": value, "semantic_category": category}
                continue
            policy = {"": "exact_text", "text": "exact_text", "date": "typed_date",
                      "number": "typed_numeric", "structured": "structured"}.get(kind)
            if policy not in MATCH_POLICIES:
                raise InputsError("Unsupported experimental field type")
            if policy == "structured":
                try:
                    value = json.loads(value)
                except ValueError as exc:
                    raise InputsError("Structured inputs require a JSON object") from exc
            data["sensitive_fields"][name] = {
                "value": value, "category": category, "match_policy": policy,
                "entry_status": "planned", "entry_provenance": "not_confirmed",
            }
        if not data["sensitive_fields"] and not data["expected_metadata"]:
            return None
    else:
        return None
    try:
        cleaned = validate_inputs(data, identity)
    except InputsError as exc:
        raise InputsError("Private inputs are invalid. Check schema, field types, and selected app.") from exc
    return {**cleaned, **identity}
