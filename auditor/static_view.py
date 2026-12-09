"""Static analysis detail and static/dynamic comparison for any app.

Static analysis finds where code might read payload keys. Dynamic
analysis shows what one experiment actually delivered. This module keeps
the code locations that summarization used to drop and connects both
views without treating either as proof of the other.
"""

from .compare import RESERVED, compare_keys

STATIC_LIMITATIONS = [
    "Static analysis covers the base APK only; code in split APKs is not inspected.",
    "Potentially relevant code is not proof that it ran.",
    "Detected cryptographic calls do not prove a notification payload was encrypted or decrypted.",
    "Candidate keys come from heuristics over constant strings and serializers.",
]


def _dotted(name):
    """Lcom/a/B; -> com.a.B ; leaves dotted names unchanged."""
    name = name.strip()
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1].replace("/", ".")
    return name


def parse_location(text, handler_classes):
    """Split an analyzer found_in entry into class, method and mechanism."""
    text = str(text).strip()
    parts = text.split(" ", 1)
    cls = parts[0]
    method = parts[1].strip() if len(parts) > 1 else None
    handlers = {_dotted(h) for h in handler_classes or []}

    if cls.endswith("$$serializer;") or cls.endswith("$$serializer"):
        mechanism = "kotlin_serializer_field"
    elif _dotted(cls) in handlers:
        mechanism = "handler_method_constant"
    elif method is None:
        mechanism = "unspecified"
    else:
        mechanism = "one_hop_callee_constant"

    return {
        "class": _dotted(cls) if (cls.startswith("L") and cls.endswith(";")) else cls,
        "method": method,
        "discovery": mechanism,
        "handler_association": _dotted(cls) in handlers,
        "source": "base_apk",
        "raw": text,
    }


def static_detail(static):
    """Per-key code references, preserving everything the analyzer recorded."""
    handlers = static.get("handler_classes") or []
    keys = []
    for entry in static.get("keys") or []:
        found = entry.get("found_in")
        found = found if isinstance(found, list) else ([found] if found else [])
        locations = [parse_location(f, handlers) for f in found]
        # Current analyzer output records the excerpt for its single selected location.
        if len(locations) == 1 and entry.get("dex_evidence"):
            locations[0]["dex_evidence"] = entry["dex_evidence"]
        keys.append({
            "key": entry.get("key"),
            "reserved_infrastructure": bool(RESERVED.match(str(entry.get("key")))),
            "locations": locations,
        })
    return {
        "package": static.get("app"),
        "app_version": static.get("version"),
        "base_apk_sha256": static.get("apk_sha256"),
        "handler_classes": [_dotted(h) for h in handlers],
        "candidate_count": len(keys),
        "keys": sorted(keys, key=lambda k: str(k["key"])),
        "decryption_detected": bool(static.get("uses_decryption")),
        "decryption_evidence": list(static.get("decryption_evidence") or []),
        "network_call_in_handler": bool(static.get("network_call_in_handler")),
        "network_evidence": list(static.get("network_evidence") or []),
        "analyzer_notes": list(static.get("notes") or []),
        "limitations": STATIC_LIMITATIONS,
    }


def _correlated_payload_keys(result, fcm_events):
    """Top-level extras keys of primary payloads that supported a finding."""
    lines = {
        (ref["source_file"], ref["line_number"])
        for finding in (result.get("field_findings") or {}).values()
        if finding.get("finding") == "confirmed_exposure"
        for ref in finding.get("evidence_refs", [])
        if ref["evidence_role"] == "primary_sdk_payload"
        and ref.get("correlation_basis", "distinctive_value")
    }
    keys = set()
    for event in fcm_events:
        location = event.get("_evidence") if isinstance(event, dict) else None
        if not location or (location["source_file"], location["line_number"]) not in lines:
            continue
        extras = (event.get("payload") or {}).get("extras") or {}
        keys |= set(extras)
    return keys


def compare_static_dynamic(static, run, result, fcm_events):
    """Field-level comparison for one run and one static report.

    Returns status "not_comparable" with a reason instead of comparing
    evidence from different apps or builds.
    """
    env = (run or {}).get("environment") or {}
    if static.get("app") != run.get("package"):
        return {"status": "not_comparable", "reason": "package_mismatch"}
    if not env.get("base_apk_sha256"):
        return {"status": "not_comparable", "reason": "run_apk_identity_not_recorded"}
    if static.get("apk_sha256") != env.get("base_apk_sha256"):
        return {"status": "not_comparable", "reason": "apk_identity_mismatch"}
    if result.get("delivery_mode") != "live":
        return {"status": "not_comparable", "reason": "live_evidence_required"}

    dynamic_keys = _correlated_payload_keys(result, fcm_events)
    if not dynamic_keys:
        return {"status": "not_comparable", "reason": "no_correlated_payload"}

    static_keys = {k["key"] for k in static.get("keys") or [] if k.get("key")}
    comparison = compare_keys(static_keys, dynamic_keys)

    # Sensitive keys: confirmed experimental matches and verified metadata.
    sensitive = {}
    for name, finding in (result.get("field_findings") or {}).items():
        if finding.get("finding") != "confirmed_exposure":
            continue
        for ref in finding.get("evidence_refs", []):
            path = ref.get("field_path") or []
            if ref["evidence_role"] == "primary_sdk_payload" and len(path) > 2 \
                    and ref.get("correlation_basis", "distinctive_value"):
                sensitive.setdefault(str(path[2]), set()).add(f"experimental input: {name}")
    metadata = result.get("metadata_validation") or {}
    for name in metadata.get("verified_metadata_fields") or []:
        for path in (metadata.get("observed_paths") or {}).get(name, []):
            if path:
                sensitive.setdefault(str(path[0]), set()).add(f"verified metadata: {name}")

    rows = []
    for key in sorted(static_keys | dynamic_keys):
        if RESERVED.match(key):
            continue
        in_static, in_dynamic = key in static_keys, key in dynamic_keys
        if key in sensitive:
            meaning = "Verified sensitive field (" + "; ".join(sorted(sensitive[key])) + ")"
        elif in_static and in_dynamic:
            meaning = "Observed and detected statically"
        elif in_dynamic:
            meaning = "Dynamic-only key: observed but not found by static analysis"
        else:
            meaning = "Not exercised in this experiment (not necessarily a false positive)"
        rows.append({
            "field": key,
            "static_analysis": "detected" if in_static else "not_detected",
            "dynamic_observation": "observed" if in_dynamic else "not_observed",
            "interpretation": meaning,
        })

    sensitive_keys = set(sensitive)
    comparison.update({
        "status": "compared",
        "run_id": run.get("run_id"),
        "package": run.get("package"),
        "base_apk_sha256": env.get("base_apk_sha256"),
        "base_apk_identity_verified": True,
        "verified_sensitive_fields": sorted(sensitive_keys),
        "verified_sensitive_found_statically": sorted(sensitive_keys & static_keys),
        "verified_sensitive_missed_statically": sorted(sensitive_keys - static_keys),
        "rows": rows,
        "interpretation": (
            f"Of {comparison['non_reserved_dynamic_key_count']} non-reserved keys observed "
            f"in correlated payloads of this experiment, {comparison['overlap_count']} were "
            f"also found by static analysis"
            + (f" ({comparison['observed_key_recall_percent']}%)."
               if comparison["observed_key_recall_percent"] is not None else ".")
            + " This is experiment-specific recall, not the analyzer's overall accuracy. "
            f"{comparison['static_only_count']} static candidates were not observed; they may "
            "belong to other scenarios, app states or notification types."
        ),
        "limitations": [
            "Dynamic keys come only from payloads correlated with experimental values.",
            "Reserved FCM infrastructure keys are excluded from the comparison.",
        ] + STATIC_LIMITATIONS,
    })
    return comparison
