"""Recompute metadata findings without exporting private values."""

from .metadata_check import FIELDS


def verify_metadata(run, snapshots, validation):
    if not isinstance(validation, dict):
        raise ValueError("Invalid validation evidence")

    if run.get("package") != "com.discord":
        raise ValueError("Unsupported metadata schema")

    if (
        validation.get("run_id") != run.get("run_id")
        or validation.get("package") != run.get("package")
    ):
        raise ValueError("Metadata evidence identity mismatch")

    if validation.get("verification_method") != (
        "researcher_supplied_expected_values"
    ):
        raise ValueError("Unknown verification method")

    if not snapshots:
        raise ValueError("No correlated snapshots")

    expected = validation.get("expected_values_private")

    if not isinstance(expected, dict):
        raise ValueError("Invalid expected values")

    results = {}

    for field in FIELDS:
        value = expected.get(field)

        if not isinstance(value, str) or not value.strip():
            results[field] = "not_tested"
            continue

        observed = {
            str(s[field])
            for s in snapshots
            if s.get(field) is not None
        }

        complete = all(
            s.get(field) is not None
            for s in snapshots
        )

        if not observed:
            status = "not_observed"
        elif observed == {value} and complete:
            status = "exact_match"
        elif value in observed:
            status = "conflicting_observations"
        else:
            status = "mismatch"

        results[field] = status

    verified = sorted(
        field for field, status in results.items()
        if status == "exact_match"
    )

    semantics = {}

    if (
        "user_username" in verified
        and validation.get("field_semantics", {}).get(
            "user_username"
        ) == "sender_display_name"
    ):
        semantics["user_username"] = "sender_display_name"

    return {
        "status": "evaluated",
        "verification_method":
            "researcher_supplied_expected_values",
        "field_results": results,
        "verified_metadata_fields": verified,
        "verified_field_semantics": semantics,
        "exact_matches": len(verified),
        "tested_fields": sum(
            status != "not_tested"
            for status in results.values()
        )
    }
