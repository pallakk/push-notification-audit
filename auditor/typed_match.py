"""Typed matching of researcher-defined values against captured fields.

Semantic category (what a value means) and match policy (how it is
detected) are separate properties.

Every match carries an evidentiary strength:
    strong  a distinctive value; one exact occurrence correlates well
    weak    a low-entropy value (short text, dates, numbers); needs
            independent corroboration before it can confirm exposure

No broad fuzzy matching. Encodings are labelled as encodings, never as
encryption, and unreadable strings are never assumed to be encrypted.
"""

import base64
import json
import math
import re
import urllib.parse
from collections import Counter
from datetime import date, datetime, timezone

from .contract import valid_marker

MATCH_POLICIES = {
    "exact_unique_marker",
    "exact_text",
    "normalized_text",
    "typed_date",
    "typed_numeric",
    "structured",
}

SEMANTIC_CATEGORIES = {
    "communication_content",
    "personal_identity",
    "relationship_metadata",
    "health",
    "location",
    "financial",
    "activity",
    "account_device_identifier",
    "other",
    "unknown",
}

# Distinctiveness threshold: estimated information content in bits.
# Heuristic for correlation strength, not a guarantee of uniqueness.
DISTINCTIVE_BITS = 60


def estimated_bits(text):
    """Length times per-character Shannon entropy (a rough estimate)."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    return entropy * n


def is_distinctive(value):
    if not isinstance(value, str):
        return False
    if valid_marker(value, "content") or valid_marker(value, "metadata"):
        return True
    return estimated_bits(value) >= DISTINCTIVE_BITS


def _walk(value, path=()):
    """Yield (field_path, leaf_value) for every leaf in a nested value."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk(item, path + (key,))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _walk(item, path + (i,))
    else:
        yield list(path), value


def _normalize(text):
    return " ".join(text.casefold().split())


def _text_matches(expected, observed, policy):
    """Return a list of match_type names for one string field."""
    if not isinstance(observed, str) or not expected:
        return []
    if expected in observed:
        return ["exact_text"]
    if policy == "normalized_text" and _normalize(expected) in _normalize(observed):
        return ["normalized_text"]
    encodings = {
        "encoded_base64": base64.b64encode(expected.encode()).decode(),
        "encoded_url": urllib.parse.quote(expected),
    }
    for name, form in encodings.items():
        if form != expected and form in observed:
            return [name]
    return []


def parse_date(value):
    """Interpret a captured value as a calendar date, or None.

    Accepts ISO dates, ISO datetimes (date taken in the stated timezone)
    and epoch seconds or milliseconds (interpreted as UTC).
    """
    if isinstance(value, bool):
        return None, None
    if isinstance(value, str):
        text = value.strip()
        try:
            return date.fromisoformat(text), "iso_date"
        except ValueError:
            pass
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).date(), "iso_datetime"
        except ValueError:
            pass
        if re.fullmatch(r"\d{10}|\d{13}", text):
            value = int(text)
        else:
            return None, None
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value
        if 946684800 <= seconds <= 4102444800:  # 2000 to 2100
            return datetime.fromtimestamp(seconds, tz=timezone.utc).date(), "epoch_utc"
    return None, None


def parse_number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", value):
        return float(value)
    return None


def _structured_subset(expected, observed):
    if isinstance(observed, str):
        try:
            observed = json.loads(observed)
        except (ValueError, TypeError):
            return False
    if not isinstance(observed, dict):
        return False
    return all(
        key in observed and (
            _structured_subset(val, observed[key]) if isinstance(val, dict)
            else str(observed[key]) == str(val)
        )
        for key, val in expected.items()
    )


def match_value(spec, values):
    """Find every captured leaf matching a field spec.

    spec: {"value", "match_policy", ...}
    values: the captured dict (payload extras or notification fields)
    Returns hits: {"field_path", "match_type", "strength", "note"}
    """
    policy = spec.get("match_policy")
    expected = spec.get("value")
    hits = []

    if policy == "structured":
        if not isinstance(expected, dict) or not expected:
            return []
        candidates = [([], values)] + [
            (path, leaf) for path, leaf in _walk(values) if isinstance(leaf, str)
        ]
        # also nested dicts
        def dicts(value, path=()):
            if isinstance(value, dict):
                yield list(path), value
                for k, v in value.items():
                    yield from dicts(v, path + (k,))
        candidates += list(dicts(values))
        seen = set()
        for path, candidate in candidates:
            key = tuple(path)
            if key in seen:
                continue
            if _structured_subset(expected, candidate):
                seen.add(key)
                hits.append({
                    "field_path": path,
                    "match_type": "structured_subset",
                    "strength": "strong" if len(expected) >= 2 else "weak",
                    "note": None,
                })
        return hits

    for path, leaf in _walk(values):
        if policy in ("exact_unique_marker", "exact_text", "normalized_text"):
            if not isinstance(expected, str):
                continue
            for match_type in _text_matches(expected, leaf, policy):
                strong = is_distinctive(expected)
                hits.append({
                    "field_path": path,
                    "match_type": match_type,
                    "strength": "strong" if strong else "weak",
                    "note": (
                        "Encoding is reversible and is not encryption."
                        if match_type.startswith("encoded_") else None
                    ),
                })

        elif policy == "typed_date":
            try:
                target = date.fromisoformat(str(expected))
            except ValueError:
                return []
            observed, how = parse_date(leaf)
            if observed == target:
                hits.append({
                    "field_path": path,
                    "match_type": "typed_date",
                    "strength": "weak",
                    "note": (
                        "Epoch value interpreted as a UTC date."
                        if how == "epoch_utc" else None
                    ),
                })

        elif policy == "typed_numeric":
            target = parse_number(expected)
            if target is None:
                return []
            if parse_number(leaf) == target:
                hits.append({
                    "field_path": path,
                    "match_type": "typed_numeric",
                    "strength": "weak",
                    "note": None,
                })

    return hits
