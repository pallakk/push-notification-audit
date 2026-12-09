"""Conservative, deterministic classification of observed payload fields.

Suggests what a captured field might mean, for exploratory review. A
suggestion never becomes a verified finding: the evidence status of each
field comes only from experimental matches, metadata verification, or
researcher annotations stored outside the evidence.

No external services are used; raw evidence never leaves the machine.
"""

import json
import re
from pathlib import Path

# Delivery infrastructure added by FCM or Android, not app data.
INFRASTRUCTURE = re.compile(
    r"^(google\.|gcm\.|from$|collapse_key$|priority$|ttl$|message_type$"
    r"|android\.|com\.google\.|__)", re.I)

# (pattern on the field name, suggested meaning, semantic category)
NAME_RULES = [
    (r"(^|_)(e_?mail|email_address)($|_)", "Possible email address", "personal_identity"),
    (r"(^|_)(phone(_?(number|no))?|mobile_?number|msisdn)($|_)", "Possible phone number", "personal_identity"),
    (r"(^|_)((first|last|full|given|family)_?name|surname|name)($|_)", "Possible personal name", "personal_identity"),
    (r"(user_?name|display_?name|nick(name)?|handle)", "Possible username or display name", "personal_identity"),
    (r"(sender|author|from_user)", "Possible sender information", "personal_identity"),
    (r"(recipient|receiver|receiving|to_user)", "Possible recipient information", "personal_identity"),
    (r"(^|_)(user|account|member|profile|customer)_?id($|_)", "Possible account identifier", "account_device_identifier"),
    (r"(device_?id|install(ation)?_?id|advertis)", "Possible device identifier", "account_device_identifier"),
    (r"(channel|conversation|thread|chat|room|group)_?(id|key)?$", "Possible conversation identifier", "relationship_metadata"),
    (r"(^|_)(message|msg|notification|notif)_?id$", "Possible message identifier", "message_metadata"),
    (r"(message|msg|body|content|text|title|alert|preview|snippet)", "Possible message or notification content", "communication_content"),
    (r"(lat(itude)?|lon(g|gitude)?|geo|location|address|city|zip|postal)", "Possible location information", "location"),
    (r"(health|medical|diagnos|symptom|medication|dose|heart|blood|glucose|weight|bmi|cycle|period|pregnan|appointment|doctor|clinic)", "Possible health information", "health"),
    (r"(amount|balance|price|payment|transaction|card|iban|account_?number|currency|invoice)", "Possible financial or transaction information", "financial"),
    (r"(avatar|profile_?(url|pic|image)|photo_?url)", "Possible profile image URL", "personal_identity"),
    (r"(steps|workout|activity|distance|calorie|sleep)", "Possible activity information", "activity"),
]

VALUE_RULES = [
    (r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", "Value looks like an email address", "personal_identity"),
    (r"^https?://", "Value is a URL", "other"),
    (r"^\+?\d[\d\s().-]{7,}\d$", "Value looks like a phone number", "personal_identity"),
]


def _key_text(field_path):
    key = next((part for part in reversed(field_path) if isinstance(part, str)), "")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)


def suggest(field_path, value):
    """Return (suggested_meaning, category, basis) or a non-match."""
    key = _key_text(field_path)
    if INFRASTRUCTURE.search(key):
        return "Delivery infrastructure", "infrastructure", "field_name"
    # Flags, types, counts and versions describe a field rather than hold
    # sensitive content, even when their name contains "message".
    if re.search(r"_(flags?|type|count|version|priority|sound)$", key, re.I):
        return "Unknown", "unknown", None
    for pattern, meaning, category in NAME_RULES:
        if re.search(pattern, key, re.I):
            return meaning, category, "field_name"
    if isinstance(value, str):
        for pattern, meaning, category in VALUE_RULES:
            if re.search(pattern, value.strip(), re.I):
                return meaning, category, "value_pattern"
    return "Unknown", "unknown", None


def value_type(value):
    """JSON type as captured. Serialized Android types are not inferred."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _leaves(value, path=()):
    if isinstance(value, dict) and value:
        for key, item in value.items():
            yield from _leaves(item, path + (key,))
    elif isinstance(value, list) and value:
        for i, item in enumerate(value):
            yield from _leaves(item, path + (i,))
    else:
        yield list(path), value


def load_annotations(path):
    """Researcher annotations, stored separately from evidence.

    Format: {"annotations_schema_version": 1, "fields": {
        "<key or dotted path>": {"meaning": "...", "category": "...", "note": "..."}}}
    """
    if path is None:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("annotations_schema_version") != 1:
        raise ValueError("Unsupported annotations file")
    fields = data.get("fields") or {}
    if not isinstance(fields, dict):
        raise ValueError("annotations.fields must be an object")
    return {
        str(k): v for k, v in fields.items() if isinstance(v, dict)
    }


def classify_fields(result, fcm_events, metadata=None, annotations=None):
    """One row per distinct payload field path seen in primary/secondary payloads.

    Evidence status precedence:
      verified_experimental_match > independently_verified >
      researcher_annotated > infrastructure > heuristic_candidate > unclassified
    """
    annotations = annotations or {}
    metadata = metadata or {}

    verified_paths = {}
    for name, finding in (result.get("field_findings") or {}).items():
        if finding.get("finding") not in ("confirmed_exposure", "potential_exposure"):
            continue
        for ref in finding.get("evidence_refs", []):
            if ref["evidence_role"] == "primary_sdk_payload" and ref.get("field_path"):
                key = tuple(ref["field_path"][2:])
                if ref.get("correlation_basis", "distinctive_value") is not None:
                    verified_paths.setdefault(key, set()).add(name)

    metadata_paths = {}
    observed = (metadata.get("observed_paths") or {})
    for name, paths in observed.items():
        if name in (metadata.get("verified_metadata_fields") or []):
            for p in paths:
                metadata_paths.setdefault(tuple(p), set()).add(name)

    rows = {}
    for event in fcm_events:
        if not isinstance(event, dict) or event.get("event") not in (
                "fcm_payload", "fcm_bundle_candidate"):
            continue
        payload = event.get("payload")
        extras = payload.get("extras") if isinstance(payload, dict) else None
        if not isinstance(extras, dict):
            continue
        source = "primary" if event["event"] == "fcm_payload" else "secondary"
        for path, value in _leaves(extras):
            key = tuple(path)
            row = rows.setdefault(key, {
                "field_path": list(path),
                "value_types": set(),
                "observed_in": {"primary": 0, "secondary": 0},
            })
            row["value_types"].add(value_type(value))
            row["observed_in"][source] += 1
            row.setdefault("_sample", value)

    out = []
    for key, row in sorted(rows.items(), key=lambda kv: [str(p) for p in kv[0]]):
        meaning, category, basis = suggest(list(key), row.pop("_sample"))
        dotted = ".".join(map(str, key))
        annotation = annotations.get(dotted) or annotations.get(str(key[-1]) if key else "")

        if key in verified_paths:
            status = "verified_experimental_match"
            note = "Matches experimental input: " + ", ".join(sorted(verified_paths[key]))
        elif key in metadata_paths:
            status = "independently_verified"
            note = "Equals controlled expected value: " + ", ".join(sorted(metadata_paths[key]))
        elif annotation:
            status = "researcher_annotated"
            note = annotation.get("note")
            meaning = annotation.get("meaning", meaning)
            category = annotation.get("category", category)
        elif category == "infrastructure":
            status = "infrastructure"
            note = None
        elif basis:
            status = "heuristic_candidate"
            note = "Suggested by " + basis.replace("_", " ")
        else:
            status = "unclassified"
            note = None

        out.append({
            "field_path": row["field_path"],
            "suggested_meaning": meaning,
            "semantic_category": category,
            "evidence_status": status,
            "note": note,
            "value_types": sorted(row["value_types"]),
            "observed_in": row["observed_in"],
        })
    return out
