"""Readable, shareable privacy report (HTML) rendered from the shareable model.

Self-contained: no scripts, no external assets, no network requests.
Every value is HTML-escaped. Status is always written in words, never
shown by colour alone.
"""

from html import escape

STAGE_STATUS = {
    "observed": ("Observed", "obs"),
    "monitored_not_observed": ("Monitored, not observed", "mon"),
    "not_monitored": ("Not monitored", "none"),
    "context": ("Context only, not measured", "ctx"),
    "not_involved": ("Not involved", "ctx"),
}

CHECK_MARK = {"passed": "✓", "failed": "✗", "not_recorded": "?", "not_applicable": "–"}

CSS = """
:root{--fg:#1d1d1f;--muted:#5f6368;--line:#d7dbe0;--bg:#fff;--soft:#f5f7f9;
--ok:#1e6b3a;--warn:#8a5a00;--bad:#a1271b;--info:#1a4f8a}
*{box-sizing:border-box}
body{margin:0;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--fg);background:var(--bg)}
main{max-width:960px;margin:0 auto;padding:28px 20px 60px}
header{border-bottom:1px solid var(--line);padding-bottom:16px;margin-bottom:20px}
h1{font-size:1.7rem;margin:.2rem 0}
h2{font-size:1.25rem;margin:2.2rem 0 .6rem;padding-top:.4rem;border-top:1px solid var(--line)}
h3{font-size:1.05rem;margin:1.2rem 0 .4rem}
.kicker{font-size:.8rem;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.muted{color:var(--muted)}
.verdict{border:2px solid var(--fg);border-radius:10px;padding:16px 18px;margin:16px 0;background:var(--soft)}
.verdict .label{font-size:1.35rem;font-weight:700}
.v-confirmed{border-color:var(--bad)} .v-potential{border-color:var(--warn)}
.v-none{border-color:var(--ok)} .v-inconclusive{border-style:dashed;border-color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:12px 0}
.cell{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.cell b{display:block;font-size:.78rem;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:.95rem}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:var(--soft);font-weight:600}
code{font:0.88em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);padding:1px 4px;border-radius:4px;overflow-wrap:anywhere}
.scroll{overflow-x:auto}
.flow{display:flex;flex-wrap:wrap;align-items:stretch;gap:6px;list-style:none;padding:0;margin:12px 0}
.flow li{flex:1 1 150px;border-radius:8px;padding:10px;border:2px solid var(--line);min-width:140px}
.flow li.obs{border-style:solid;border-color:var(--bad);background:#fff6f5}
.flow li.mon{border-style:dashed;border-color:var(--info)}
.flow li.none{border-style:dotted;border-color:var(--muted)}
.flow li.ctx{border-style:dotted;border-color:var(--line);background:var(--soft)}
.flow .arrow{flex:0 0 auto;align-self:center;border:0;min-width:0;padding:0 2px;color:var(--muted)}
.badge{display:inline-block;font-size:.78rem;font-weight:700;border:1px solid currentColor;border-radius:999px;padding:1px 8px;margin:4px 0}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0}
.notif{max-width:420px;border:1px solid var(--line);border-radius:14px;padding:12px 14px;box-shadow:0 2px 8px rgba(0,0,0,.08);background:#fff}
.notif .t{font-weight:700} .notif .row{margin:2px 0}
details{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin:8px 0}
summary{cursor:pointer;font-weight:600}
summary:focus-visible,a:focus-visible{outline:3px solid var(--info);outline-offset:2px}
ul{padding-left:1.2rem}
.legend span{margin-right:14px;font-size:.9rem}
@media (max-width:600px){.flow .arrow{transform:rotate(90deg);flex-basis:100%;text-align:center}}
@media print{details{border:0;padding:0} summary{list-style:none} .flow li{break-inside:avoid} a{color:inherit}}
"""


def e(value):
    if value is None or value == "" or value == []:
        return '<span class="muted">Not recorded</span>'
    if isinstance(value, (list, tuple)):
        return escape(", ".join(str(v) for v in value))
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return escape(str(value))


def _verdict_class(verdict):
    return {"Confirmed exposure": "v-confirmed", "Potential exposure": "v-potential",
            "No exposure observed": "v-none"}.get(verdict, "v-inconclusive")


def _path(path):
    return " › ".join(str(p) for p in path) if path else ""


def _cell(label, value):
    return f'<div class="cell"><b>{escape(label)}</b>{e(value)}</div>'


def _refs_table(refs):
    if not refs:
        return '<p class="muted">No record-level references.</p>'
    rows = "".join(
        f"<tr><td><code>{e(r['source_file'])}</code> line {e(r['line_number'])}</td>"
        f"<td>{e(r['evidence_role'])}</td><td><code>{escape(_path(r['field_path']))}</code></td>"
        f"<td>{e(r['match_type'])}</td>"
        f"<td>{'Yes' if r['within_observation_window'] else 'Not checked' if r['within_observation_window'] is None else 'No'}</td></tr>"
        for r in refs)
    return ("<table><caption class='muted' style='text-align:left'>Evidence references "
            "(values are not shown)</caption><thead><tr><th>Record</th><th>Role</th>"
            "<th>Field</th><th>Match</th><th>In window</th></tr></thead><tbody>"
            f"{rows}</tbody></table>")


def render_readable(model):
    m = model
    exp = m["experiment"]
    app_name = m["app"]["name"] or m["app"]["package"]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>Push notification privacy report: {escape(str(app_name))}</title>",
        f"<style>{CSS}</style></head><body><main>",
        "<header><div class='kicker'>Push notification privacy report</div>",
        f"<h1>{e(app_name)}</h1>",
        f"<div class='muted'>{e(m['app']['package'])} · version {e(m['app']['version'])} · "
        f"run <code>{e(m['run_id'])}</code></div>",
    ]
    if m["evidence_origin"] != "original":
        parts.append(f"<p class='badge' style='color:var(--warn)'>Evidence origin: {e(m['evidence_origin'])}. "
                     "Not empirical evidence.</p>")
    parts.append(f"<p class='muted'>{e(m['sharing_note'])}</p></header>")

    # A. Overview
    parts += [
        "<section aria-labelledby='s-overview'><h2 id='s-overview'>Overview</h2>",
        f"<div class='verdict {_verdict_class(m['verdict'])}' role='status'>"
        f"<div class='kicker'>Main finding</div><div class='label'>{e(m['verdict'])}</div>"
        f"<p>{e(m['verdict_text'])}</p>"
        f"<p><b>Measurement quality:</b> {e(m['measurement_quality_text'])}</p></div>",
        "<div class='grid'>",
        _cell("Experiment date", exp["date"]),
        _cell("Scenario", exp["scenario"]),
        _cell("Mode", "Synthetic (constructed on device)" if exp["delivery_mode"] == "synthetic" else "Live delivery"),
        _cell("Requested app state", exp["requested_app_state"]),
        _cell("Observed app state", exp["observed_app_state"]),
        _cell("App state verified", exp["app_state_verified"]),
        "</div></section>",
    ]

    window = m.get("notification_window") or {}
    if window.get("unchecked"):
        parts.append("<p class='card'><b>Notification timing could not be verified.</b> "
                     "These callbacks are retained for review and excluded from the in-window count.</p>")

    # B. What did we test
    source = {"researcher_provided": "Description provided by the researcher.",
              "control_definition": "This run is a research control; description from its definition.",
              "configuration": "Summary generated from the recorded experiment configuration."}
    parts += ["<section aria-labelledby='s-test'><h2 id='s-test'>What did we test?</h2>",
              f"<p>{e(exp['description'])}</p>",
              f"<p class='muted'>{e(source.get(exp['description_source']))}</p>"]
    if m["control"]:
        c = m["control"]
        outcome = {True: "The outcome matched the expectation.",
                   False: "The outcome did not match the expectation.",
                   None: "Compare with other repetitions to evaluate this control."}[c["outcome_matches_expectation"]]
        parts.append(f"<div class='card'><b>Research control: {e(c['label'])}</b><p>{e(c['purpose'])}</p>"
                     f"<p><b>Expected:</b> {e(c['expected_outcome'])}<br><b>Result:</b> {e(outcome)}</p></div>")
    if exp["inputs"]:
        rows = "".join(
            f"<tr><td>{e(i['name'])}</td><td>{e(i['category_label'])}</td>"
            f"<td>{e(i['value']) if not i['value_redacted'] else '<span class=muted>Private (redacted)</span>'}</td>"
            f"<td>Planned</td><td>{e(i['entry'])}</td>"
            f"<td>{e({'confirmed_exposure': 'Observed', 'potential_exposure': 'Observed (synthetic)', 'candidate_match': 'Candidate only'}.get(i['observed'], 'Not observed'))}</td></tr>"
            for i in exp["inputs"])
        parts.append("<h3>Experimental inputs</h3><table><thead><tr><th>Input</th><th>Category</th>"
                     "<th>Value</th><th>Planned</th><th>Entered</th><th>Observed</th></tr></thead>"
                     f"<tbody>{rows}</tbody></table>"
                     "<p class='muted'>A planned value shows intent only. It is not proof that it was "
                     "entered, sent or observed.</p>")
    parts.append("</section>")

    # C. Information flow
    parts += ["<section aria-labelledby='s-flow'><h2 id='s-flow'>What happened to the information?</h2>",
              "<p class='legend muted'><span>Solid border: observed</span><span>Dashed: monitored, not observed</span>"
              "<span>Dotted: context or not monitored</span></p><ol class='flow'>"]
    for i, stage in enumerate(m["flow"]):
        text, cls = STAGE_STATUS.get(stage["status"], (stage["status"], "ctx"))
        if i:
            parts.append("<li class='arrow' aria-hidden='true'>→</li>")
        parts.append(f"<li class='{cls}'><div><b>{e(stage['label'])}</b></div>"
                     f"<span class='badge'>{e(text)}</span><div class='muted'>{e(stage['note'])}</div></li>")
    parts.append("</ol><p class='muted'>Only stages marked observed were measured. Provider-side "
                 "operations are architectural context, not measured evidence.</p></section>")

    # D. Findings
    parts += ["<section aria-labelledby='s-find'><h2 id='s-find'>What sensitive information was observed?</h2>"]
    if not m["findings"]:
        parts.append("<p>No field-level findings were produced.</p>")
    for group in m["findings"]:
        parts.append(f"<h3>{e(group['category_label'])}</h3>")
        for f in group["fields"]:
            tech = f["technical_payload_fields"]
            parts.append(
                f"<div class='card'><span class='badge'>{e(f['status_label'])}</span> "
                f"<b>{e(f['name'])}</b><p>{e(f['explanation'])}</p>"
                + (f"<p class='muted'>Technical fields: <code>{e(tech)}</code></p>" if tech else "")
                + (f"<details><summary>Evidence references</summary>{_refs_table(f['evidence_refs'])}</details>"
                   if f["evidence_refs"] else "")
                + "</div>")
    if m["metadata"]["status"] not in ("evaluated",):
        parts.append("<p class='muted'>Metadata such as sender or conversation identifiers was not "
                     "independently verified in this run.</p>")
    parts.append("</section>")

    # E. Notification presentation
    if m["notifications"]:
        parts += ["<section aria-labelledby='s-notif'><h2 id='s-notif'>Notification presentation</h2>",
                  "<p class='muted'>Reconstructed from notification listener observations. This is not a "
                  "screenshot. Notification posting does not prove FCM origin, lock-screen visibility, "
                  "or that a user saw it. Text other than experimental values is redacted.</p>"]
        for n in m["notifications"]:
            f = n["fields"]
            title = f.get("title")
            body_rows = "".join(f"<div class='row'>{e(f[k])}</div>" for k in ("text", "bigText", "subText", "textLines") if f.get(k))
            parts.append(f"<div class='notif' role='img' aria-label='Reconstructed notification'>"
                         f"<div class='muted' style='font-size:.8rem'>{e(m['app']['name'] or m['app']['package'])}</div>"
                         f"<div class='t'>{e(title) if title else ''}</div>{body_rows}</div>"
                         f"<p class='muted'>From <code>{e(n['source_file'])}</code> line {e(n['line_number'])}</p>")
        parts.append("</section>")

    # F. Why it matters
    parts += ["<section aria-labelledby='s-why'><h2 id='s-why'>Why does this matter?</h2><ul>"]
    parts += [f"<li>{e(w)}</li>" for w in m["why_it_matters"]]
    parts.append("</ul></section>")

    # G. Measurement reliability
    parts += ["<section aria-labelledby='s-rel'><h2 id='s-rel'>Measurement reliability</h2>",
              "<table><thead><tr><th>Check</th><th>Status</th></tr></thead><tbody>"]
    parts += [f"<tr><td>{e(c['label'])}</td><td>{CHECK_MARK[c['status']]} {e(c['status_text'])}</td></tr>"
              for c in m["checks"]]
    parts.append("</tbody></table><p class='muted'>A check is shown as passed only when the recorded evidence shows it.</p>")
    if m["diagnostics"]:
        parts.append("<h3>Measurement problems</h3>")
        for d in m["diagnostics"]:
            parts.append(f"<details><summary>{e(d['title'])} <span class='badge'>{e(d['severity'])}</span></summary>"
                         f"<p>{e(d['explanation'])}</p><p><b>Effect:</b> {e(d['effect_on_interpretation'])}</p>"
                         f"<p><b>Next steps:</b> {e(d['next_steps'])}</p>"
                         f"<p class='muted'>Code <code>{e(d['code'])}</code> · {e(d['component'])} · {e(d['phase'])}</p></details>")
    fs = m["failure_summary"]
    if fs:
        def ul(items):
            return "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>" if items else "<p class='muted'>None recorded.</p>"
        parts.append("<h3>What happened in this run</h3>"
                     f"<p><b>Attempted:</b> {e(fs['attempted'])}</p>"
                     f"<b>What worked</b>{ul(fs['worked'])}<b>What failed</b>{ul(fs['failed'])}"
                     f"<b>Evidence preserved</b>{ul(fs['evidence_preserved'])}"
                     f"<b>Conclusions still possible</b>{ul(fs['conclusions_still_possible'])}"
                     f"<b>Why no further conclusions</b>{ul(fs['why_no_further_conclusions'])}"
                     f"<b>How to repeat or repair</b>{ul(fs['how_to_repeat_or_repair'])}")
    parts.append("</section>")

    # H. Recommendations
    if m["recommendations"]:
        parts += ["<section aria-labelledby='s-rec'><h2 id='s-rec'>Suggested application improvements</h2>",
                  "<p class='muted'>Design options with trade-offs, not guarantees of end-to-end privacy.</p><ul>"]
        parts += [f"<li>{e(r['recommendation'])} <span class='muted'>Trade-off: {e(r['trade_off'])}</span></li>"
                  for r in m["recommendations"]]
        parts.append("</ul></section>")

    # Static analysis (summary)
    sd = m.get("static_dynamic")
    if m.get("static"):
        s = m["static"]
        parts += ["<section aria-labelledby='s-static'><h2 id='s-static'>Static analysis</h2>",
                  f"<p>{e(s['candidate_count'])} candidate payload keys were found in the base APK. "
                  f"Decryption-related code detected: {e(s['decryption_detected'])}. "
                  f"Network call in handler: {e(s['network_call_in_handler'])}.</p>"]
        if sd and sd.get("status") == "compared":
            rows = "".join(f"<tr><td><code>{e(r['field'])}</code></td><td>{e(r['static_analysis'])}</td>"
                           f"<td>{e(r['dynamic_observation'])}</td><td>{e(r['interpretation'])}</td></tr>"
                           for r in sd["rows"])
            parts.append(f"<p>{e(sd['interpretation'])}</p><details><summary>Field comparison</summary>"
                         "<table><thead><tr><th>Field</th><th>Static</th><th>Dynamic</th><th>Interpretation</th></tr></thead>"
                         f"<tbody>{rows}</tbody></table></details>")
        elif sd:
            parts.append(f"<p class='muted'>Static and dynamic evidence were not compared: {e(sd.get('reason'))}.</p>")
        parts.append("<ul class='muted'>" + "".join(f"<li>{e(l)}</li>" for l in s["limitations"]) + "</ul></section>")

    # I. Scope and limitations
    parts += ["<section aria-labelledby='s-lim'><h2 id='s-lim'>Scope and limitations</h2><ul>"]
    parts += [f"<li>{e(l)}</li>" for l in m["limitations"]]
    parts += ["<li>This report does not rate the overall safety of the app and does not assess the "
              "provider's retention, access or use of data, or legal compliance.</li></ul></section>"]

    # Technical details
    t = m["technical"]
    parts += ["<section aria-labelledby='s-tech'><h2 id='s-tech'>Technical details</h2><details><summary>Environment and evidence</summary>",
              "<table><tbody>"]
    labels = {"run_id": "Run ID", "app_version": "App version", "base_apk_sha256": "Base APK SHA-256",
              "apk_set_sha256": "Installed APK set SHA-256", "android_api": "Android API level",
              "cpu_architecture": "CPU architecture", "frida_version": "Frida version",
              "tool_version": "Auditor version", "tool_commit": "Auditor commit",
              "app_state_method": "App state method", "app_state_sample_count": "App state samples",
              "capture_sources": "Capture sources", "device_clock_offset_seconds": "Device clock offset (s)"}
    parts += [f"<tr><th>{escape(labels[k])}</th><td><code>{e(v)}</code></td></tr>" for k, v in t.items()]
    ec = m["evidence_check"]
    parts += [f"<tr><th>Evidence files</th><td>{e(ec['present_files'])}</td></tr>",
              f"<tr><th>Unreadable records</th><td>{e(ec['issue_count'])}</td></tr>",
              f"<tr><th>Matching method</th><td><code>{e(m['correlation_method'])}</code></td></tr>",
              f"<tr><th>Internal verdict values</th><td><code>{e(m['verdict'])}</code> / "
              f"<code>{e(m['measurement_quality'])}</code></td></tr>",
              "</tbody></table></details></section>",
              "<footer class='muted' style='margin-top:40px'>Generated offline by the Push Notification "
              "Privacy Auditor. No external resources are loaded.</footer>",
              "</main></body></html>"]
    return "".join(parts)
