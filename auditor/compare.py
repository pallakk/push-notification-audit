"""Compare static APK candidates against correlated live observations."""

import argparse
import json
from pathlib import Path

from .metadata_check import correlated_snapshots
from .events import read_events
from .metadata_findings import verify_metadata
from .field_classifier import INFRASTRUCTURE as RESERVED


def compare_keys(static_keys, raw_dynamic_keys):
    static_keys = set(static_keys)
    raw_dynamic_keys = set(raw_dynamic_keys)

    reserved = {
        key for key in raw_dynamic_keys
        if RESERVED.match(key)
    }

    dynamic_keys = raw_dynamic_keys - reserved
    reserved_static = {key for key in static_keys if RESERVED.match(key)}
    relevant_static = static_keys - reserved_static

    overlap = relevant_static & dynamic_keys

    return {
        "static_candidate_count": len(static_keys),
        "non_reserved_static_key_count": len(relevant_static),
        "reserved_static_keys": sorted(reserved_static),
        "field_filter_policy": "delivery_infrastructure_v2",
        "raw_dynamic_key_count": len(raw_dynamic_keys),
        "reserved_dynamic_keys": sorted(reserved),
        "non_reserved_dynamic_key_count": len(dynamic_keys),
        "overlap_count": len(overlap),
        "overlap_keys": sorted(overlap),
        "static_only_count": len(relevant_static - dynamic_keys),
        "static_only_keys": sorted(relevant_static - dynamic_keys),
        "dynamic_only_count": len(dynamic_keys - relevant_static),
        "dynamic_only_keys": sorted(dynamic_keys - relevant_static),
        "observed_key_recall_percent": round(
            100 * len(overlap) / len(dynamic_keys), 2
        ) if dynamic_keys else None
    }


def compare_run(run_dir, static_path):
    run_dir = Path(run_dir)

    run = json.loads(
        (run_dir / "run.json").read_text(encoding="utf-8")
    )

    static = json.loads(
        Path(static_path).read_text(encoding="utf-8-sig")
    )

    if static["app"] != run["package"]:
        raise ValueError("Package mismatch")

    if static["apk_sha256"] != (
        run["environment"]["base_apk_sha256"]
    ):
        raise ValueError("APK fingerprint mismatch")

    if run.get("delivery_mode") != "live":
        raise ValueError("Genuine live evidence required")

    snapshots = correlated_snapshots(
        run, read_events(run_dir / "fcm.jsonl")
    )

    static_keys = {
        entry["key"] for entry in static["keys"]
    }

    raw_dynamic_keys = {
        key
        for snapshot in snapshots
        for key in snapshot
    }

    result = compare_keys(
        static_keys, raw_dynamic_keys
    )

    verified_metadata = set()
    semantics = {}

    validation_path = run_dir / "metadata_validation.json"

    if validation_path.is_file():
        validation = json.loads(
            validation_path.read_text(encoding="utf-8")
        )

        verified = verify_metadata(
            run, snapshots, validation
        )

        verified_metadata = set(
            verified["verified_metadata_fields"]
        )

        semantics = verified["verified_field_semantics"]

    confirmed_content = {
        key
        for key in raw_dynamic_keys
        if not RESERVED.match(key)
        and any(
            run["marker"] in str(snapshot.get(key, ""))
            for snapshot in snapshots
        )
    }

    sensitive = verified_metadata | confirmed_content

    result.update({
        "package": run["package"],
        "run_id": run["run_id"],
        "app_version": run["environment"]["app_version"],
        "base_apk_sha256": static["apk_sha256"],
        "base_apk_identity_verified": True,
        "confirmed_content_fields": sorted(
            confirmed_content
        ),
        "verified_metadata_fields": sorted(
            verified_metadata
        ),
        "verified_field_semantics": semantics,
        "confirmed_sensitive_fields": sorted(sensitive),
        "confirmed_sensitive_fields_found_statically":
            sorted(sensitive & static_keys),
        "confirmed_sensitive_fields_missed_statically":
            sorted(sensitive - static_keys),
        "limitations": [
            "Static analysis covers the base APK only.",
            "Dynamic evidence covers the selected experiment.",
            "Static-only candidates are not necessarily false positives.",
            "Observed-key recall is experiment-specific.",
            "Metadata values are independently supplied by the researcher."
        ]
    })

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--static", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)

    args = parser.parse_args()

    report = compare_run(args.run_dir, args.static)

    args.out.parent.mkdir(parents=True, exist_ok=True)

    args.out.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))
    print("[SAVED]", args.out)


if __name__ == "__main__":
    main()
