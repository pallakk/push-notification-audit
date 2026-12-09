"""Field-level comparison of two experiments (regression or condition change).

Works on shareable report models, so any experiment type can be compared:
previews on/off, foreground/background, plaintext/encrypted controls,
full content/ID-only, app version A/B, or two scenarios of one app.

An inconclusive candidate is never reported as a privacy improvement.
"""

from html import escape

from .readable_report import CSS

POSITIVE = {"confirmed_exposure", "independently_verified", "potential_exposure"}


def field_states(model):
    """Map field name -> comparable state for one experiment."""
    states = {}
    inconclusive = model["verdict"] == "Inconclusive"
    for group in model["findings"]:
        for f in group["fields"]:
            status = f["status"]
            if status in ("undetermined", "candidate_match") and inconclusive:
                status = "inconclusive"
            states[f["name"]] = {"status": status, "category": group["category"]}
    return states


LABELS = {
    "confirmed_exposure": "Confirmed exposure",
    "independently_verified": "Verified",
    "potential_exposure": "Potential exposure",
    "not_observed": "Scoped absence observed",
    "omitted_by_design": "Omitted by design",
    "candidate_match": "Candidate only",
    "undetermined": "Not established",
    "inconclusive": "Inconclusive",
    "not_tested": "Not tested",
}


def interpret(before, after, candidate_complete):
    if before == "not_tested" and after == "not_tested":
        return "Not tested in either experiment"
    if after in ("inconclusive", "undetermined", "candidate_match"):
        return "Cannot establish change"
    if before == "not_tested":
        return "Newly established finding" if after in POSITIVE else "Newly tested"
    if after == "not_tested":
        return "Not tested in candidate"
    if before in ("inconclusive", "undetermined", "candidate_match"):
        return "Newly established finding" if after in POSITIVE else "Cannot establish change"
    if before in POSITIVE and after in POSITIVE:
        return "No observed change"
    if before in POSITIVE and after in ("not_observed", "omitted_by_design"):
        return ("Exposure reduced within tested scenario" if candidate_complete
                else "Cannot establish change")
    if before in ("not_observed", "omitted_by_design") and after in POSITIVE:
        return "Exposure increased within tested scenario"
    if before == after:
        return "No observed change"
    return "Changed; review the evidence"


def comparability(base, cand):
    """Which conditions differ, and whether that prevents interpretation."""
    def get(m, *keys):
        v = m
        for k in keys:
            v = (v or {}).get(k)
        return v

    checks = []

    def add(name, a, b, blocking, note=""):
        checks.append({"condition": name, "baseline": a, "candidate": b,
                       "same": a == b, "blocks_interpretation": blocking and a != b,
                       "note": note})

    add("Application package", get(base, "app", "package"), get(cand, "app", "package"), True)
    a_build = get(base, "technical", "apk_set_sha256")
    b_build = get(cand, "technical", "apk_set_sha256")
    if not a_build or not b_build:
        build = "build_identity_unknown"
        note = "Build identity was not recorded for at least one run, so it is unknown whether the app version changed."
    elif a_build == b_build:
        build = "same_build"
        note = "Same build: differences come from experimental conditions, not app versions."
    else:
        build = "cross_version"
        note = "Different builds: this is a cross-version comparison."
    add("Application build (APK set)", a_build, b_build, False, note)
    add("Delivery mode", get(base, "experiment", "delivery_mode"),
        get(cand, "experiment", "delivery_mode"), True)
    add("Scenario", get(base, "experiment", "scenario"), get(cand, "experiment", "scenario"), False,
        "Different scenarios may exercise different notification types.")
    add("Requested app state", get(base, "experiment", "requested_app_state"),
        get(cand, "experiment", "requested_app_state"), False)
    add("Experimental fields", sorted(f["name"] for f in base["experiment"]["inputs"]),
        sorted(f["name"] for f in cand["experiment"]["inputs"]), False,
        "Fields tested in only one experiment are reported as not tested in the other.")
    add("Observation duration (s)", get(base, "experiment", "observe_seconds"),
        get(cand, "experiment", "observe_seconds"), False)
    add("Instrumentation scope", get(base, "technical", "capture_sources"),
        get(cand, "technical", "capture_sources"), False)
    add("Measurement quality", base["measurement_quality"], cand["measurement_quality"], False,
        "Incomplete measurement limits what a change can show.")
    return checks, build


def compare_models(base, cand):
    if base["run_id"] == cand["run_id"]:
        raise ValueError("Distinct experiments required")
    checks, build = comparability(base, cand)
    blocked = [c["condition"] for c in checks if c["blocks_interpretation"]]
    b_states, c_states = field_states(base), field_states(cand)
    complete = cand["measurement_quality"] == "complete_within_scope"

    rows = []
    for name in sorted(set(b_states) | set(c_states)):
        b = b_states.get(name, {"status": "not_tested"})
        c = c_states.get(name, {"status": "not_tested"})
        meaning = ("Not comparable: " + ", ".join(blocked)) if blocked else \
            interpret(b["status"], c["status"], complete)
        rows.append({
            "field": name,
            "category": b.get("category") or c.get("category"),
            "baseline": b["status"], "candidate": c["status"],
            "baseline_label": LABELS.get(b["status"], b["status"]),
            "candidate_label": LABELS.get(c["status"], c["status"]),
            "interpretation": meaning,
        })

    notes = []
    if build == "same_build" and base["experiment"]["delivery_mode"] == "synthetic":
        notes.append("Synthetic differential experiments on the same APK do not establish "
                     "cross-version application behavior.")
    if not complete:
        notes.append("The candidate measurement is not complete; reductions cannot be established.")
    return {
        "comparison_schema_version": 1,
        "baseline_run_id": base["run_id"],
        "candidate_run_id": cand["run_id"],
        "baseline_verdict": base["verdict"],
        "candidate_verdict": cand["verdict"],
        "comparison_type": build,
        "comparable": not blocked,
        "conditions": checks,
        "fields": rows,
        "notes": notes,
    }


def render_comparison(cmp):
    def e(v):
        if isinstance(v, list):
            v = ", ".join(map(str, v))
        return escape("Not recorded" if v is None else str(v))
    rows = "".join(
        f"<tr><td><code>{e(r['field'])}</code></td><td>{e(r['baseline_label'])}</td>"
        f"<td>{e(r['candidate_label'])}</td><td>{e(r['interpretation'])}</td></tr>"
        for r in cmp["fields"])
    conds = "".join(
        f"<tr><td>{e(c['condition'])}</td><td><code>{e(c['baseline'])}</code></td>"
        f"<td><code>{e(c['candidate'])}</code></td><td>{'Same' if c['same'] else 'Different'}"
        f"{' (prevents interpretation)' if c['blocks_interpretation'] else ''}</td><td>{e(c['note'])}</td></tr>"
        for c in cmp["conditions"])
    return "".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<title>Experiment comparison</title>", f"<style>{CSS}</style></head><body><main>",
        "<header><div class='kicker'>Experiment comparison</div>",
        f"<h1>{e(cmp['baseline_run_id'])} → {e(cmp['candidate_run_id'])}</h1>",
        f"<p class='muted'>{ {'same_build': 'Same build', 'cross_version': 'Cross-version', 'build_identity_unknown': 'Build identity unknown'}[cmp['comparison_type']] } comparison. "
        f"Baseline: {e(cmp['baseline_verdict'])}. Candidate: {e(cmp['candidate_verdict'])}.</p></header>",
        "" if cmp["comparable"] else "<div class='verdict v-inconclusive'><b>Not comparable.</b> "
        "A blocking condition differs; see below.</div>",
        "<h2>Field-level changes</h2><table><thead><tr><th>Sensitive field</th><th>Baseline</th>"
        f"<th>Candidate</th><th>Interpretation</th></tr></thead><tbody>{rows}</tbody></table>",
        "<p class='muted'>An inconclusive candidate is never treated as a privacy improvement.</p>",
        "<h2>Comparable conditions</h2><table><thead><tr><th>Condition</th><th>Baseline</th><th>Candidate</th>"
        f"<th>Status</th><th>Note</th></tr></thead><tbody>{conds}</tbody></table>",
        "<ul>" + "".join(f"<li>{e(n)}</li>" for n in cmp["notes"]) + "</ul>",
        "</main></body></html>",
    ])
