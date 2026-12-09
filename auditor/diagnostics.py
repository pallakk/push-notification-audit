"""Structured diagnostics and measurement checks.

Evaluators report problems as short strings. This module maps them to
stable diagnostic codes with a safe, human-readable explanation, the
effect on scientific interpretation and suggested next steps.

Raw problem strings and runtime error messages can contain file paths or
identifiers, so they are kept only in the private part of the result.

measurement_checks() lists which reliability checks actually passed,
based only on recorded evidence. A check is never shown as passed just
because the software expected it to pass.
"""

# code: (component, phase, title, explanation, effect, next steps)
CATALOG = {
    "SDK_HOOK_NOT_ATTACHED": (
        "firebase_sdk_hook", "instrumentation",
        "Firebase SDK hook did not attach",
        "The intended incoming Firebase boundary was not successfully monitored.",
        "Payload contents at the SDK boundary cannot be established for this run.",
        "Check the Frida server and agent logs, confirm the app process was running, then repeat the run.",
    ),
    "PRIMARY_HOOK_UNAVAILABLE": (
        "firebase_sdk_hook", "instrumentation",
        "No compatible primary Firebase hook",
        "The agent inspected available Firebase methods but could not install a supported primary SDK or RemoteMessage callback hook.",
        "Only secondary evidence is available; it cannot confirm FCM delivery or sensitive exposure.",
        "Review attempted and unavailable hook records in private fcm.jsonl. Check SDK obfuscation and process coverage, then retry with a supported build or device.",
    ),
    "EXPLORATORY_ONLY": (
        "payload_classification", "evaluation",
        "Exploratory candidates are unverified",
        "The run captured or sought payloads without controlled experimental values to verify whether any field contains information the researcher entered.",
        "Heuristic categories are candidates and do not establish sensitive information exposure.",
        "Use a custom-input experiment with fictional values and a documented entry context if field-level exposure verification is needed.",
    ),
    "EXPLORATORY_NO_PAYLOAD": (
        "firebase_sdk_hook", "observation",
        "No primary Firebase payload captured",
        "No supported primary Firebase payload was recorded during this exploratory window.",
        "This does not show that the app did not send a notification or protected its contents.",
        "Check the selected trigger, observation window, adaptive hook status, and process coverage; repeat if authorized.",
    ),
    "LISTENER_UNAVAILABLE": (
        "notification_listener", "instrumentation",
        "Notification listener unavailable",
        "The independent notification listener did not report that it was ready.",
        "Notification-posting evidence may be incomplete.",
        "Re-grant notification access to the listener app and repeat its smoke test.",
    ),
    "COLLECTOR_NOT_READY": (
        "collection", "instrumentation",
        "A collector never became ready",
        "At least one evidence collector did not confirm readiness before observation.",
        "Some events during the run may not have been recorded.",
        "Review the setup log and repeat the run after both collectors report ready.",
    ),
    "NO_MATCHING_MARKER": (
        "matching", "evaluation",
        "No matching experimental value",
        "The intended experimental value could not be correlated with a monitored payload.",
        "No exposure finding can be made; absence of the value does not show the app is privacy-preserving.",
        "Confirm the test message was actually sent with the exact marker, and that the app received it during the window.",
    ),
    "NOTIFICATION_WITHOUT_SDK_PAYLOAD": (
        "correlation", "evaluation",
        "Notification without SDK payload",
        "A notification was posted, but no matching primary Firebase SDK payload was recorded.",
        "The notification may be local or may use a delivery path that was not observed.",
        "Check secondary hook coverage and whether the app fetches content after a data-less push.",
    ),
    "CANDIDATE_ONLY": (
        "correlation", "evaluation",
        "Only secondary Bundle evidence",
        "Matching data was seen only by the secondary Bundle hook, not by the primary Firebase SDK hook.",
        "Secondary candidates cannot establish that the data arrived through FCM.",
        "Check that the primary SDK hook attached to the process that received the message.",
    ),
    "CAPTURE_LIMIT_REACHED": (
        "firebase_sdk_hook", "collection",
        "Capture limit reached",
        "The instrumentation stopped recording some payload fields because of its capture limit.",
        "Additional payload fields or events may not have been recorded.",
        "Raise the agent capture limit if appropriate, or note the limitation in results.",
    ),
    "APP_STATE_UNVERIFIED": (
        "app_state", "preparation",
        "App state unverified",
        "The requested foreground or background condition could not be established.",
        "Findings cannot be attributed to a specific app state.",
        "Repeat with app-state sampling enabled and confirm the app stays in the requested state.",
    ),
    "APK_IDENTITY_MISMATCH": (
        "apk_identity", "evaluation",
        "APK identity mismatch",
        "Static and dynamic evidence refer to different APK builds.",
        "Static and dynamic evidence cannot safely be attributed to the same build.",
        "Re-run static analysis on the exact APK that was installed for the experiment.",
    ),
    "EXPERIMENT_INTERRUPTED": (
        "experiment", "observation",
        "Experiment interrupted or incomplete",
        "The observation did not finish normally, so only partial observations are available.",
        "Conclusions are limited to what was recorded before the interruption.",
        "Repeat the run and let the full observation window complete.",
    ),
    "NO_DELIVERY_OBSERVED": (
        "experiment", "observation",
        "No incoming message observed",
        "The observation window completed, but no incoming Firebase payload was recorded.",
        "No exposure finding can be made. For an idle control this is the expected result.",
        "If a message was sent, confirm it was delivered to the test device during the window.",
    ),
    "INVALID_CHRONOLOGY": (
        "timing", "evaluation",
        "Invalid observation chronology",
        "Recorded timestamps are missing, malformed or out of order.",
        "Evidence cannot be reliably associated with the intended experiment window.",
        "Check host and device clocks and repeat the run.",
    ),
    "NOTIFICATION_OUTSIDE_WINDOW": (
        "timing", "evaluation",
        "Marker notification outside the observation window",
        "A notification containing the experimental value was recorded before the run started or after it ended.",
        "That notification was excluded; its timing suggests a clock or evidence-mixing problem.",
        "Check the device clock offset and make sure evidence files belong to this run only.",
    ),
    "NOTIFICATION_TIMING_UNCHECKED": (
        "timing", "evaluation",
        "Notification timing not checked",
        "No device clock window or offset was recorded, so notification times could not be checked.",
        "Notification evidence is shown but could include events from outside the run.",
        "Newer runtime versions record the device clock offset; repeat the run if timing matters.",
    ),
    "FOREIGN_EVIDENCE": (
        "evidence_files", "ingestion",
        "Evidence from another run",
        "Some records belong to a different run or app package.",
        "Those records were ignored; the evidence folder may be mixed.",
        "Make sure each run folder contains only its own evidence files.",
    ),
    "MALFORMED_EVIDENCE": (
        "evidence_files", "ingestion",
        "Malformed evidence records",
        "Some evidence lines could not be read or were not in the expected structure.",
        "Those records were ignored, so the measurement is incomplete.",
        "Inspect the listed lines in the private developer report; they may indicate a crash during writing.",
    ),
    "COLLECTION_ERRORS": (
        "collection", "collection",
        "Collection errors recorded",
        "The runtime recorded one or more errors during collection.",
        "Some observations may be missing.",
        "Review the private error log for this run.",
    ),
    "COVERAGE_GAP": (
        "collection", "observation",
        "Coverage gap",
        "A collector was not watching for part of the run, or coverage was not recorded.",
        "Events during the gap may have been missed.",
        "Check heartbeat logs and process changes, then repeat if needed.",
    ),
    "INSTRUMENTATION_FAILURE": (
        "instrumentation", "collection",
        "Instrumentation failure recorded",
        "An attach, script, hook, parse or listener-disconnect error event was recorded.",
        "Coverage during the run is incomplete.",
        "Review the instrumentation errors in the private report and repeat the run.",
    ),
    "UNVERIFIED_PROVENANCE": (
        "firebase_sdk_hook", "evaluation",
        "Unverified payload provenance",
        "A payload record did not come from the expected live Firebase SDK hook.",
        "That record cannot support an FCM exposure finding.",
        "Check the instrumentation source recorded for each payload.",
    ),
    "RECEIPT_PROBLEM": (
        "sender", "trigger",
        "Missing or inconsistent sender receipt",
        "The controlled sender receipt is missing or does not match the experiment plan.",
        "Delivery of the planned values cannot be confirmed for a controlled experiment.",
        "Re-send using the controlled sender and keep its receipt with the run.",
    ),
    "SYNTHETIC_SETUP": (
        "synthetic_injection", "trigger",
        "Synthetic experiment setup invalid",
        "The synthetic injection plan, receipt or lifecycle evidence was missing or inconsistent.",
        "Potential exposure cannot be demonstrated for this run.",
        "Repeat the synthetic run with matching static guidance and receipt.",
    ),
    "UNSUPPORTED_EXPERIMENT": (
        "evidence_contract", "ingestion",
        "Unsupported experiment configuration",
        "The run uses a schema, mode or field set that this analysis version does not support.",
        "No finding can be made by this analysis version.",
        "Check the evidence schema version and experiment configuration.",
    ),
    "LEGACY_EVIDENCE": (
        "evidence_contract", "ingestion",
        "Historical evidence",
        "The run predates the current evidence contract.",
        "Negative findings are not made from historical evidence.",
        "Repeat the experiment with the current runtime if a scoped absence is needed.",
    ),
    "EVALUATION_ERROR": (
        "analysis", "evaluation",
        "Evidence could not be evaluated",
        "The analysis stopped because required evidence was missing or invalid.",
        "No finding can be made.",
        "See the private diagnostic details for the exact reason.",
    ),
    "WEAK_MATCH_UNCORROBORATED": (
        "matching", "evaluation",
        "Weak match without corroboration",
        "A low-entropy value (such as a date, number or short text) appeared, but nothing independent ties it to the experiment.",
        "The match is reported as a candidate only, not as confirmed exposure.",
        "Provide the expected field path, pair it with a distinctive value, or repeat with a changed value.",
    ),
    "INVALID_INPUTS": (
        "experiment_inputs", "ingestion",
        "Invalid experiment inputs file",
        "The researcher-supplied experiment inputs file could not be read or does not match this run.",
        "No finding can be made from those inputs.",
        "Check the inputs file format, run_id and package.",
    ),
    "UNCLASSIFIED_PROBLEM": (
        "analysis", "evaluation",
        "Other measurement problem",
        "A measurement problem was recorded that has no specific explanation yet.",
        "The measurement is incomplete.",
        "See the private diagnostic details.",
    ),
}

# Exact problem strings (lower-cased) to codes.
PROBLEM_CODES = {
    "frida hook readiness missing": "SDK_HOOK_NOT_ATTACHED",
    "sdk hook readiness missing": "SDK_HOOK_NOT_ATTACHED",
    "frida hook never reported ready": "SDK_HOOK_NOT_ATTACHED",
    "notification listener readiness missing": "LISTENER_UNAVAILABLE",
    "notification listener never reported ready": "LISTENER_UNAVAILABLE",
    "independent listener readiness missing": "LISTENER_UNAVAILABLE",
    "collector readiness not established": "COLLECTOR_NOT_READY",
    "one collector never became ready": "COLLECTOR_NOT_READY",
    "no sdk payload correlated by exact body marker": "NO_MATCHING_MARKER",
    "no validated synthetic marker propagation established": "NO_MATCHING_MARKER",
    "payload capture truncated": "CAPTURE_LIMIT_REACHED",
    "observation completion missing": "EXPERIMENT_INTERRUPTED",
    "observation completion event missing": "EXPERIMENT_INTERRUPTED",
    "observation did not finish (run cut short?)": "EXPERIMENT_INTERRUPTED",
    "normal fcm observation not established": "EXPERIMENT_INTERRUPTED",
    "run did not finish with normal fcm observation": "EXPERIMENT_INTERRUPTED",
    "nothing arrived: no fcm payload and no alert within the window": "NO_MATCHING_MARKER",
    "invalid observation chronology": "INVALID_CHRONOLOGY",
    "invalid observation boundary": "INVALID_CHRONOLOGY",
    "invalid observation end": "INVALID_CHRONOLOGY",
    "invalid payload timestamp": "INVALID_CHRONOLOGY",
    "invalid notification timestamp": "INVALID_CHRONOLOGY",
    "invalid trigger chronology": "INVALID_CHRONOLOGY",
    "invalid synthetic chronology": "INVALID_CHRONOLOGY",
    "lifecycle timestamps disagree": "INVALID_CHRONOLOGY",
    "invalid lifecycle ordering": "INVALID_CHRONOLOGY",
    "missing timestamp": "INVALID_CHRONOLOGY",
    "timestamp lacks timezone": "INVALID_CHRONOLOGY",
    "invalid device clock offset": "INVALID_CHRONOLOGY",
    "invalid device notification window": "INVALID_CHRONOLOGY",
    "device notification window missing": "INVALID_CHRONOLOGY",
    "acceptance returned after observation ended": "INVALID_CHRONOLOGY",
    "marker notification outside observation window": "NOTIFICATION_OUTSIDE_WINDOW",
    "foreign evidence record": "FOREIGN_EVIDENCE",
    "evidence belongs to another run": "FOREIGN_EVIDENCE",
    "foreign or malformed evidence": "FOREIGN_EVIDENCE",
    "malformed evidence record": "MALFORMED_EVIDENCE",
    "unreadable evidence record": "MALFORMED_EVIDENCE",
    "malformed sdk payload": "MALFORMED_EVIDENCE",
    "malformed sdk extras": "MALFORMED_EVIDENCE",
    "collection errors recorded": "COLLECTION_ERRORS",
    "collector errors recorded": "COLLECTION_ERRORS",
    "coverage gap or unknown coverage": "COVERAGE_GAP",
    "complete coverage not established": "COVERAGE_GAP",
    "coverage gap: a collector was not watching for part of the run": "COVERAGE_GAP",
    "instrumentation failure recorded": "INSTRUMENTATION_FAILURE",
    "instrumentation failure or gap recorded": "INSTRUMENTATION_FAILURE",
    "no supported primary firebase hook was available": "PRIMARY_HOOK_UNAVAILABLE",
    "exploratory capture has no experimental values; heuristic labels are unverified candidates": "EXPLORATORY_ONLY",
    "no primary firebase payload was captured during exploratory observation": "EXPLORATORY_NO_PAYLOAD",
    "unverified payload provenance": "UNVERIFIED_PROVENANCE",
    "acceptance receipt missing": "RECEIPT_PROBLEM",
    "missing acceptance receipt": "RECEIPT_PROBLEM",
    "receipt belongs to another experiment": "RECEIPT_PROBLEM",
    "receipt fields do not match experiment": "RECEIPT_PROBLEM",
    "receipt marker mismatch": "RECEIPT_PROBLEM",
    "unsupported receipt schema": "RECEIPT_PROBLEM",
    "unexpected trigger method": "RECEIPT_PROBLEM",
    "firebase acceptance not established": "RECEIPT_PROBLEM",
    "invalid firebase message id": "RECEIPT_PROBLEM",
    "unexpected marker representation": "RECEIPT_PROBLEM",
    "invalid controlled sender mode": "RECEIPT_PROBLEM",
    "injection receipt missing": "SYNTHETIC_SETUP",
    "injection receipt identity mismatch": "SYNTHETIC_SETUP",
    "injection receipt does not match plan": "SYNTHETIC_SETUP",
    "synthetic collection incomplete": "SYNTHETIC_SETUP",
    "invalid synthetic lifecycle evidence": "SYNTHETIC_SETUP",
    "invalid synthetic marker plan": "SYNTHETIC_SETUP",
    "unexpected synthetic fields": "SYNTHETIC_SETUP",
    "static guidance mismatch": "SYNTHETIC_SETUP",
    "missing or duplicate lifecycle event": "SYNTHETIC_SETUP",
    "invalid independent routing id": "SYNTHETIC_SETUP",
    "unexpected live evidence in synthetic run": "SYNTHETIC_SETUP",
    "unexpected omitted marker in notification": "SYNTHETIC_SETUP",
    "unsupported synthetic experiment": "UNSUPPORTED_EXPERIMENT",
    "unsupported synthetic variant": "UNSUPPORTED_EXPERIMENT",
    "unsupported third-party experiment": "UNSUPPORTED_EXPERIMENT",
    "invalid third-party body marker": "UNSUPPORTED_EXPERIMENT",
    "unsupported run schema": "UNSUPPORTED_EXPERIMENT",
    "unsupported evidence schema": "UNSUPPORTED_EXPERIMENT",
    "not a controlled experiment": "UNSUPPORTED_EXPERIMENT",
    "live delivery required": "UNSUPPORTED_EXPERIMENT",
    "missing run identity": "UNSUPPORTED_EXPERIMENT",
    "invalid run metadata": "UNSUPPORTED_EXPERIMENT",
    "no marker recorded in run.json": "UNSUPPORTED_EXPERIMENT",
    "synthetic evaluation not implemented yet": "UNSUPPORTED_EXPERIMENT",
    "legacy evidence insufficient for negative exposure findings": "LEGACY_EVIDENCE",
    "no sdk payload correlated by a distinctive or corroborated value": "NO_MATCHING_MARKER",
    "weak match without independent corroboration": "WEAK_MATCH_UNCORROBORATED",
    "invalid experiment inputs": "INVALID_INPUTS",
}

PREFIX_CODES = (
    ("evidence could not be evaluated", "EVALUATION_ERROR"),
    ("collector errors:", "COLLECTION_ERRORS"),
    ("unknown delivery_mode", "UNSUPPORTED_EXPERIMENT"),
)

# Problems that prevent any finding, versus problems that only limit it.
BLOCKING = {
    "SDK_HOOK_NOT_ATTACHED", "NO_MATCHING_MARKER", "INVALID_CHRONOLOGY",
    "RECEIPT_PROBLEM", "SYNTHETIC_SETUP", "UNSUPPORTED_EXPERIMENT",
    "EVALUATION_ERROR", "CANDIDATE_ONLY", "INVALID_INPUTS",
}


def code_for(problem):
    text = str(problem).strip().lower()
    if text in PROBLEM_CODES:
        return PROBLEM_CODES[text]
    for prefix, code in PREFIX_CODES:
        if text.startswith(prefix):
            return code
    return "UNCLASSIFIED_PROBLEM"


def _entry(code, result):
    component, phase, title, explanation, effect, next_steps = CATALOG[code]
    # A blocking problem on a run that still has a positive finding only
    # limits interpretation; it does not erase the finding.
    positive = result.get("label") in ("Confirmed exposure", "Potential exposure")
    severity = "blocking" if code in BLOCKING and not positive else "limiting"
    return {
        "code": code,
        "severity": severity,
        "component": component,
        "phase": phase,
        "title": title,
        "explanation": explanation,
        "effect_on_interpretation": effect,
        "next_steps": next_steps,
    }


def diagnose(run, result, fcm=(), notifications=()):
    """Return {"diagnostics": [...], "private_details": [...]}.

    diagnostics is safe for shareable reports; private_details holds the
    raw problem strings and runtime error messages.
    """
    run = run if isinstance(run, dict) else {}
    codes = []
    private = []

    def add(code, raw=None):
        if code not in codes:
            codes.append(code)
        if raw is not None:
            private.append({"code": code, "raw": str(raw)})

    # The same "normal observation not established" problem means
    # different things depending on the recorded run status.
    status = run.get("status")
    status_codes = {
        "inconclusive_no_events": "NO_DELIVERY_OBSERVED",
        "notification_only_origin_unknown": "NOTIFICATION_WITHOUT_SDK_PAYLOAD",
        "partial_coverage": "COVERAGE_GAP",
    }

    for problem in result.get("problems", []):
        code = code_for(problem)
        if (
            code == "EXPERIMENT_INTERRUPTED"
            and str(problem).lower() in (
                "normal fcm observation not established",
                "run did not finish with normal fcm observation",
            )
            and status in status_codes
        ):
            code = status_codes[status]
        add(code, problem)

    for error in run.get("errors") or []:
        add("COLLECTION_ERRORS", error)

    # Conditions derivable from structured evidence.
    if status == "notification_only_origin_unknown":
        add("NOTIFICATION_WITHOUT_SDK_PAYLOAD")

    coverage = result.get("instrumentation_coverage") or {}
    if (
        coverage.get("candidate_only_message_ids")
        and not coverage.get("primary_message_ids")
    ):
        add("CANDIDATE_ONLY")

    if (
        result.get("delivery_mode") == "live"
        and run.get("app_state_verified") is not True
        and run.get("app_state_requested") not in (None, "any")
    ):
        add("APP_STATE_UNVERIFIED")

    window = result.get("notification_window") or {}
    if window.get("method") == "not_checked" and window.get("posted"):
        add("NOTIFICATION_TIMING_UNCHECKED")

    if result.get("measurement_quality") == "legacy_unverified":
        add("LEGACY_EVIDENCE")

    return {
        "diagnostics": [_entry(code, result) for code in codes],
        "private_details": private,
    }


# ---- measurement checks ----------------------------------------------------

PASSED, FAILED, NOT_RECORDED, NOT_APPLICABLE = (
    "passed", "failed", "not_recorded", "not_applicable",
)

CHECK_LABELS = {
    "marker_matched": "Experimental value correlated",
    "apk_identity": "APK identity recorded and consistent",
    "instrumentation_initialized": "Instrumentation initialized",
    "primary_firebase_hook": "Primary Firebase payload boundary available",
    "listener_initialized": "Notification listener initialized",
    "app_state_verified": "Application state verified",
    "observation_completed": "Observation window completed",
    "metadata_verified": "Metadata independently verified",
    "capture_complete": "No capture limits reached",
    "coverage_complete": "No coverage gaps recorded",
    "notification_timing": "Notification timing checked against window",
}


def _events(rows, kind):
    return [e for e in rows if isinstance(e, dict) and e.get("event") == kind]


def measurement_checks(run, result, fcm=(), notifications=(), static=None):
    """Reliability checks, each derived only from recorded evidence."""
    run = run if isinstance(run, dict) else {}
    mode = result.get("delivery_mode")
    refs = [
        ref
        for finding in (result.get("field_findings") or {}).values()
        for ref in finding.get("evidence_refs", [])
    ]
    checks = {}

    # Value correlation is distinct from exploratory coverage.
    experiment_type = run.get("experiment_type", "messaging")
    if experiment_type == "exploratory":
        checks["marker_matched"] = NOT_APPLICABLE
    elif experiment_type == "custom_inputs":
        checks["marker_matched"] = PASSED if result.get("confirmed_fields") else FAILED
    elif mode == "synthetic":
        matched = any(r["evidence_role"] == "synthetic_notification" for r in refs)
        checks["marker_matched"] = PASSED if matched else FAILED
    else:
        matched = any(
            r["evidence_role"] == "primary_sdk_payload"
            and r["match_type"] == "exact_marker" for r in refs
        )
        checks["marker_matched"] = PASSED if matched else FAILED

    # APK identity.
    env = run.get("environment") or {}
    base = env.get("base_apk_sha256")
    if not base:
        checks["apk_identity"] = NOT_RECORDED
    elif static is not None:
        checks["apk_identity"] = (
            PASSED if static.get("apk_sha256") == base else FAILED
        )
    else:
        checks["apk_identity"] = PASSED

    # Instrumentation.
    if mode == "synthetic":
        loaded = run.get("synthetic_agent_loaded")
        checks["instrumentation_initialized"] = (
            NOT_RECORDED if loaded is None else PASSED if loaded else FAILED
        )
    else:
        checks["instrumentation_initialized"] = (
            PASSED if _events(fcm, "hook_ready") else FAILED
        )

    capabilities = _events(fcm, "instrumentation_capabilities")
    checks["primary_firebase_hook"] = (
        NOT_RECORDED if not capabilities else
        PASSED if any(e.get("primary_hook_available") is True for e in capabilities)
        else FAILED
    )

    checks["listener_initialized"] = (
        PASSED if _events(notifications, "listener_ready") else FAILED
    )

    verified = run.get("app_state_verified")
    checks["app_state_verified"] = (
        NOT_RECORDED if verified is None else PASSED if verified else FAILED
    )

    if mode == "synthetic":
        checks["observation_completed"] = (
            PASSED if run.get("status") == "synthetic_observed" else FAILED
        )
    else:
        checks["observation_completed"] = (
            PASSED if _events(fcm, "observation_finished") else FAILED
        )

    metadata = result.get("metadata_validation") or {}
    if metadata.get("status") == "evaluated":
        checks["metadata_verified"] = (
            PASSED if metadata.get("exact_matches") else FAILED
        )
    else:
        checks["metadata_verified"] = NOT_APPLICABLE

    payloads = _events(fcm, "fcm_payload") + _events(fcm, "fcm_bundle_candidate")
    if not payloads:
        checks["capture_complete"] = NOT_APPLICABLE
    else:
        truncated = any(
            isinstance(e.get("payload"), dict) and e["payload"].get("truncated")
            for e in payloads
        )
        checks["capture_complete"] = FAILED if truncated else PASSED

    gap = run.get("coverage_gap")
    checks["coverage_complete"] = (
        NOT_RECORDED if gap is None else FAILED if gap else PASSED
    )

    window = result.get("notification_window") or {}
    method = window.get("method")
    if mode == "synthetic":
        checks["notification_timing"] = (
            PASSED if run.get("device_notification_window") else NOT_RECORDED
        )
    elif method is None:
        checks["notification_timing"] = NOT_APPLICABLE
    elif method == "not_checked":
        checks["notification_timing"] = NOT_RECORDED
    else:
        # Unrelated notifications outside the window are normal; only a
        # marker notification outside it, or a bad timestamp, fails.
        problems = result.get("problems", [])
        checks["notification_timing"] = (
            FAILED if window.get("invalid_timestamp")
            or "Marker notification outside observation window" in problems
            else PASSED
        )

    return [
        {"check": name, "label": CHECK_LABELS[name], "status": status}
        for name, status in checks.items()
    ]
