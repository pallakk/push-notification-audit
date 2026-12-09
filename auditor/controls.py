"""Formal research controls (handover section 22).

A control is an experiment whose outcome is known in advance. Comparing
the actual outcome with the expected one shows whether the measurement
pipeline behaves as intended.

The control type comes from run.json "control_type" when the runtime
records it (proposed field), otherwise it is inferred only where the
evidence makes it unambiguous: the controlled sender mode, or an idle
scenario name.
"""

CONTROLS = {
    "known_plaintext": {
        "label": "Known plaintext receiver",
        "purpose": "Shows that the monitoring can detect content that is deliberately exposed.",
        "expected_outcome": "Confirmed exposure of the planted message content.",
    },
    "known_encrypted": {
        "label": "Known encrypted receiver",
        "purpose": "Checks whether the planted plaintext is absent at the monitored boundary while another representation is present.",
        "expected_outcome": "Message content not observed in plaintext; the run itself is measured successfully.",
    },
    "known_id_only": {
        "label": "Known ID-only payload",
        "purpose": "Checks that content deliberately left out of the push payload is not reported.",
        "expected_outcome": "No exposure observed within the monitored scope.",
    },
    "idle": {
        "label": "Idle observation",
        "purpose": "Evaluates unrelated traffic and accidental correlation when nothing is sent.",
        "expected_outcome": "No experimental value is correlated with any payload.",
    },
    "repeated_notification": {
        "label": "Repeated notification scenario",
        "purpose": "Checks that repeating the same scenario gives consistent findings.",
        "expected_outcome": "Findings consistent with the other repetitions (compare in a campaign report).",
    },
    "unsent_marker": {
        "label": "Unsent experimental marker",
        "purpose": "A marker is planned but never sent, to check for false correlation.",
        "expected_outcome": "The marker is not correlated with any payload.",
    },
    "instrumentation_failure": {
        "label": "Instrumentation failure fixture",
        "purpose": "Checks that a broken measurement is reported as inconclusive, never as safe.",
        "expected_outcome": "Inconclusive.",
    },
}

SENDER_MODE_CONTROLS = {
    "leaky": "known_plaintext",
    "encrypted": "known_encrypted",
    "sync": "known_id_only",
}


def control_type(run, receipt=None):
    explicit = run.get("control_type")
    if explicit in CONTROLS:
        return explicit, "recorded"
    if run.get("package") == "com.sfgg.pushtest" and run.get("delivery_mode") == "live":
        mode = (receipt or {}).get("sender_mode")
        if mode in SENDER_MODE_CONTROLS:
            return SENDER_MODE_CONTROLS[mode], "controlled_sender_mode"
    scenario = str(run.get("scenario") or "").lower()
    if "idle" in scenario.split("_") or scenario.endswith("idle"):
        return "idle", "scenario_name"
    return None, None


def evaluate_control(run, result, receipt=None):
    kind, basis = control_type(run, receipt)
    if kind is None:
        return None

    label = result.get("label")
    body = ((result.get("field_findings") or {}).get("message_body") or {}).get("finding")

    if kind == "known_plaintext":
        matched = label == "Confirmed exposure" and body == "confirmed_exposure"
    elif kind == "known_encrypted":
        matched = body != "confirmed_exposure" and label != "Inconclusive"
    elif kind == "known_id_only":
        matched = label == "No exposure observed"
    elif kind in ("idle", "unsent_marker"):
        matched = not result.get("confirmed_fields")
    elif kind == "instrumentation_failure":
        matched = label == "Inconclusive"
    else:
        matched = None  # needs comparison across runs

    return {
        "control_type": kind,
        "identified_by": basis,
        **CONTROLS[kind],
        "outcome_matches_expectation": matched,
    }
