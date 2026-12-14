"""Check expected metadata values against captured payloads (works for any app).

Researchers supply controlled expected values (sender account,
conversation identifier, ...). They are compared against payloads that
were already correlated by a distinctive experimental value, so a match
is tied to the experiment and not to unrelated traffic.

Identifiers are compared by full-value equality, never by substring.

Verification levels:
  independently_verified  captured value equals controlled expected value
                          in a correlated payload
  researcher_annotated    researcher interpretation without verification
  heuristically_suspected field name or pattern suggests sensitive data
  unclassified            captured but meaning unknown

Expected values are private and never exported to shareable reports.
"""

from .metadata_check import FIELDS as DISCORD_FIELDS
from .provenance import EVIDENCE_KEY, evidence_ref


def _leaves(value, path=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, path + (key,))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _leaves(item, path + (i,))
    else:
        yield list(path), value


def _at_path(value, path):
    for key in path:
        if isinstance(value, dict) and key in value:
            value = value[key]
        elif isinstance(value, list) and isinstance(key, int) and 0 <= key < len(value):
            value = value[key]
        else:
            return None, False
    return value, True


def verify_expected_metadata(expected, correlated_payloads):
    """Compare expected metadata with correlated payload extras.

    expected: {name: {"value", "semantic_category", "expected_field_path"}}
    correlated_payloads: list of payload events (with payload.extras)
    """
    if not correlated_payloads:
        return {
            "status": "not_evaluated",
            "reason": "no_correlated_payload",
            "field_results": {name: "not_tested" for name in expected},
            "verified_metadata_fields": [],
            "verification_levels": {},
            "observed_paths": {},
            "exact_matches": 0,
            "tested_fields": 0,
        }

    snapshots = [e["payload"]["extras"] for e in correlated_payloads]
    results, levels, paths, refs = {}, {}, {}, {}

    for name, spec in expected.items():
        value = spec["value"]
        path = spec.get("expected_field_path")

        if path is not None:
            observed = []
            for snap in snapshots:
                leaf, found = _at_path(snap, path)
                observed.append(str(leaf) if found and leaf is not None else None)
            present = [v for v in observed if v is not None]
            if not present:
                status = "not_observed"
            elif set(present) == {value} and len(present) == len(snapshots):
                status = "exact_match"
            elif value in present:
                status = "conflicting_observations"
            else:
                status = "mismatch"
            matched_paths = [path] if value in present else []
        else:
            matched_paths = []
            per_snapshot = []
            for snap in snapshots:
                hits = [p for p, leaf in _leaves(snap)
                        if leaf is not None and not isinstance(leaf, (dict, list))
                        and str(leaf) == value]
                per_snapshot.append(bool(hits))
                for p in hits:
                    if p not in matched_paths:
                        matched_paths.append(p)
            if not any(per_snapshot):
                status = "not_observed"
            elif all(per_snapshot):
                status = "exact_match"
            else:
                status = "conflicting_observations"

        results[name] = status
        paths[name] = matched_paths
        if status == "exact_match":
            levels[name] = "independently_verified"
            for event, snap in zip(correlated_payloads, snapshots):
                if not event.get(EVIDENCE_KEY):
                    continue
                for matched_path in matched_paths:
                    leaf, found = _at_path(snap, matched_path)
                    if found and leaf is not None and str(leaf) == value:
                        refs.setdefault(name, []).append(evidence_ref(
                            event, {"field_path": matched_path, "form": "exact_value"},
                            role="primary_sdk_payload", within_window=True,
                        ))

    verified = sorted(n for n, s in results.items() if s == "exact_match")
    return {
        "status": "evaluated",
        "verification_method": "researcher_supplied_expected_values",
        "field_results": results,
        "verified_metadata_fields": verified,
        "verification_levels": levels,
        "observed_paths": paths,
        "evidence_refs": refs,
        "exact_matches": len(verified),
        "tested_fields": len(results),
    }


def discord_expected_metadata(validation):
    """Convert a Discord metadata_validation.json to the general format."""
    expected = validation.get("expected_values_private") or {}
    categories = {
        "user_username": "personal_identity",
        "user_id": "personal_identity",
        "receiving_user_id": "personal_identity",
        "channel_id": "relationship_metadata",
        "message_id": "message_metadata",
    }
    return {
        field: {
            "value": expected[field],
            "semantic_category": categories[field],
            "expected_field_path": [field],
        }
        for field in DISCORD_FIELDS
        if isinstance(expected.get(field), str) and expected[field].strip()
    }
