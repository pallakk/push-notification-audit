"""Readable, shareable privacy report (HTML) rendered from the shareable model.

Self-contained: no scripts, no external assets, no network requests.
Every value is HTML-escaped. Status is always written in words, never
shown by colour alone.
"""

import re
from html import escape
from .app_identity import resolve_app_identity
from .html_report import STATIC_CSS, app_identity_line, evidence_files_section

CSS = STATIC_CSS + """
:root{--fg:var(--ink);--line:var(--rule);--bg:var(--paper);--soft:var(--wash);
--ok:#1e6b3a;--warn:#8a5a00;--bad:#a1271b;--info:#1a4f8a}
*{box-sizing:border-box}
header{border-bottom:1px solid var(--line);margin-bottom:20px}
h2{font-size:1.6rem;margin:1rem 0 .6rem}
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
@media (max-width:600px){table{display:block;max-width:100%;overflow-x:auto}}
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
    return " › ".join(str(p) for p in path or [])


def _table(headers, rows):
    return ("<div class='scroll'><table><thead><tr>"
            + "".join(f"<th>{e(h)}</th>" for h in headers)
            + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
            + "</tbody></table></div>")


def _evidence(refs, explanation=None, artifact=None, files=()):
    records = []
    explorer = next((f.get("href") for f in files if f["filename"] == "developer_report.html"), None)
    for ref in refs:
        if not ref.get("source_file") or not ref.get("line_number"):
            continue
        path = _path(ref.get("field_path"))
        detail = ref.get("match_type") or ref.get("boundary") or ref.get("event")
        source, line = ref["source_file"], ref["line_number"]
        event = ref.get("event_type") or ref.get("event")
        location = f"<code>{e(source)}</code> line {e(line)}"
        if explorer and isinstance(line, int) and (
            (source == "fcm.jsonl" and event in {"fcm_payload", "fcm_bundle_candidate"})
            or (source == "notifications.jsonl" and event in {"notification_posted", "notification_removed"})
        ):
            location = f'<a href="{e(explorer)}#rec-{source}-{line}">{location}</a> (private)'
        records.append(
            f"<li>{location}"
            + (f" · <code>{e(path)}</code>" if path else "")
            + (f" · {e(detail.replace('_', ' '))}" if detail else "") + "</li>"
        )
    content = f"<p>{e(explanation)}</p>" if explanation else ""
    if records:
        content += "<ul>" + "".join(dict.fromkeys(records)) + "</ul><p>Recorded locations only. Values are withheld.</p>"
    else:
        content += "<p>No record-level reference was recorded.</p>"
    if artifact:
        item = next((f for f in files if f.get("artifact", f["filename"]) == artifact), {})
        label = e(item.get("filename") or ("Experiment inputs" if artifact == "experiment_inputs" else artifact))
        link = f'<a href="{e(item["href"])}"><code>{label}</code></a>' if item.get("href") else f"<code>{label}</code>"
        content += f"<p>Verification artifact: {link} (local private evidence).</p>"
    return "<details><summary>View evidence</summary>" + content + "</details>"


def _finding_tables(m, synthetic):
    verified, candidates = [], []
    files = m.get("file_inventory") or []
    for group in m["findings"]:
        for finding in group["fields"]:
            status = finding["status"]
            if status not in {"confirmed_exposure", "independently_verified", "candidate_match", "potential_exposure"}:
                continue
            name = finding.get("description") or finding["name"].replace("_", " ").capitalize()
            fields = finding["technical_payload_fields"]
            payload = "<br>".join(f"<code>{e(f)}</code>" for f in fields) or "No payload field established"
            if synthetic and not fields and finding["technical_notification_fields"]:
                if finding.get("synthetic_input_field"):
                    payload = f"Injected field: <code>{e(finding['synthetic_input_field'])}</code>"
                payload += "<br>Notification: " + ", ".join(
                    f"<code>{e(f)}</code>" for f in finding["technical_notification_fields"])
            row = (e(name), payload,
                   _evidence(finding["evidence_refs"], finding["explanation"],
                             finding.get("verification_artifact"), files))
            if status in {"confirmed_exposure", "independently_verified"} or (synthetic and status == "potential_exposure"):
                verified.append(row)
            else:
                candidates.append(row)
    for item in m.get("field_classification", []):
        if item["evidence_status"] not in {"heuristic_candidate", "researcher_annotated"}:
            continue
        path = item["field_path"]
        # Arbitrary keys can contain private text as well as field identifiers.
        if not path or any(not re.fullmatch(r"[\w.\-/]{1,128}", str(part)) for part in path):
            continue
        refs = [dict(ref, field_path=["payload", "extras", *path]) for ref in item["evidence_refs"]]
        label = ("Heuristic candidate" if item["evidence_status"] == "heuristic_candidate"
                 else "Researcher annotation (unverified)")
        candidates.append((label, f"<code>{e(_path(path))}</code>", _evidence(refs, files=files)))
    headers = ("Information", "Payload field(s)", "Evidence")
    parts = ["<section aria-labelledby='s-find'><h2 id='s-find'>Sensitive information observed</h2>"]
    if verified:
        heading = "Observed after local injection" if synthetic else "Verified findings"
        parts += [f"<h3>{heading}</h3>", _table(headers, verified)]
    else:
        parts.append("<p>No sensitive information was verified in the recorded evidence.</p>")
    if candidates:
        parts += ["<details><summary>Unverified candidates</summary>"
                  "<p>These fields or value matches need independent verification.</p>",
                  _table(headers, candidates), "</details>"]
    return "".join(parts) + "</section>"


def _input_status(item, synthetic):
    status = {"confirmed_exposure": "Observed in FCM payload",
              "potential_exposure": "Observed after local injection" if synthetic else "Potential match",
              "candidate_match": "Unverified match",
              "omitted_by_design": "Omitted by design"}.get(item["observed"], "Not observed")
    if status in {"Not observed", "Unverified match", "Potential match"} and item["entry"] == "not independently confirmed":
        status += " · Input entry unconfirmed"
    return status


def _technical(m):
    exp = m["experiment"]
    labels = {"run_id": "Run ID", "app_version": "App version", "base_apk_sha256": "Base APK SHA-256",
              "apk_set_sha256": "Installed APK set SHA-256", "android_api": "Android API level",
              "cpu_architecture": "CPU architecture", "frida_version": "Frida version",
              "tool_version": "Auditor version", "tool_commit": "Auditor commit",
              "app_state_method": "App state method", "app_state_sample_count": "App state samples",
              "capture_sources": "Capture sources", "device_clock_offset_seconds": "Device clock offset (s)"}
    rows = [(labels[k], f"<code>{e(v)}</code>") for k, v in m["technical"].items()]
    rows += [(label, e(exp.get(key))) for label, key in (
        ("Experiment date", "date"), ("Scenario", "scenario"), ("Requested app state", "requested_app_state"),
        ("Observed app state", "observed_app_state"), ("App state verified", "app_state_verified"),
    )]
    ec = m["evidence_check"]
    rows += [("Evidence files", e(ec["present_files"])),
             ("Log records by file", e([f"{name}: {count}" for name, count in ec["record_counts"].items()])),
             ("Evidence issues", e(ec["issue_count"])),
             ("Matching method", e(m["correlation_method"])),
             ("Measurement quality", e(m["measurement_quality"]))]
    parts = ["<section aria-labelledby='s-tech'><h2 id='s-tech'>Technical details</h2>"
             "<details><summary>Environment and evidence</summary>", _table(("Detail", "Recorded value"), rows),
             "<h3>Measurement checks</h3>",
             _table(("Check", "Status"), [(e(c["label"]), e(c["status_text"])) for c in m["checks"]])]
    for d in m["diagnostics"]:
        parts.append(f"<p><b>{e(d['title'])}</b> (<code>{e(d['code'])}</code>) "
                     f"{e(d['explanation'])} {e(d['next_steps'])}</p>")
    if m["limitations"]:
        parts.append("<ul>" + "".join(f"<li>{e(l)}</li>" for l in m["limitations"]) + "</ul>")
    return "".join(parts) + "</details></section>"


PRACTICE_LINKS = (
    "https://firebase.google.com/docs/cloud-messaging/encryption",
    "https://developer.android.com/quality/privacy-and-security",
    "https://developer.android.com/reference/android/app/Notification",
)


def _practices(m):
    if not m["recommendations"]:
        return ""
    fcm, data, visibility = PRACTICE_LINKS
    push_context = ("If this information is sent through FCM, consider"
                    if m["experiment"]["delivery_mode"] == "synthetic" else "Consider")
    advice = [
        ("Protect push payloads", push_context + " application-level encryption or a minimal push signal "
         "followed by an authenticated fetch directly from the app’s server.", fcm, "Firebase encryption guidance"),
        ("Minimize data", "Send only the content and metadata needed for the notification.", data, "Android privacy guidance"),
    ]
    if m["observation_counts"].get("notification_callbacks"):
        advice.append(("Limit lock-screen previews", "Android visibility settings govern presentation. "
                       "FCM payload confidentiality requires separate controls.", visibility, "Android Notification reference"))
    return ("<section aria-labelledby='s-rec'><h2 id='s-rec'>Recommended privacy practices</h2><ul>"
            + "".join(f'<li><b>{title}.</b> {text} <a href="{url}" rel="noreferrer">{source}</a></li>'
                      for title, text, url, source in advice)
            + "</ul></section>")


def render_readable(m):
    exp = m["experiment"]
    synthetic = exp["delivery_mode"] == "synthetic"
    app = resolve_app_identity(m["app"]["package"], name=m["app"]["name"], version=m["app"]["version"])
    if m["evidence_origin"] == "generated_test_data":
        mode = "Generated fixture data (not empirical) · " + ("Synthetic injection example" if synthetic else "Live-mode example")
    else:
        mode = "Synthetic injection (local)" if synthetic else "Live experiment (observing genuine push delivery)"
        if m["evidence_origin"] != "original":
            mode += " · " + e(m["evidence_origin"])
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>Push notification privacy report: {e(app['name'])}</title>",
        f"<style>{CSS}</style></head><body><main><header>",
        f"<h1>{e(app['name'])} notification privacy audit</h1>", app_identity_line(app),
        f"<p class='badge'>{mode}</p><div class='muted'>Run <code>{e(m['run_id'])}</code></div>",
    ]
    if m.get("file_inventory"):
        parts.append("<nav aria-label='Report sections'><a href='#evidence-files'>Evidence &amp; Output Files</a></nav>")
    parts += [f"<p class='muted'>{e(m['sharing_note'])}</p></header>",
              "<section aria-labelledby='s-overview'><h2 id='s-overview'>Overview</h2>",
              f"<div class='verdict {_verdict_class(m['verdict'])}' role='status'>"
              f"<div class='label'>{e(m['verdict'])}</div><p>{e(m['verdict_text'])}</p></div>"]
    if m["measurement_quality"] != "complete_within_scope":
        parts.append(f"<p class='muted'>{e(m['measurement_quality_text'])}</p>")
        effects = dict.fromkeys(d["effect_on_interpretation"] for d in m["diagnostics"] if d["effect_on_interpretation"])
        if effects:
            parts.append("<ul>" + "".join(f"<li>{e(effect)}</li>" for effect in effects) + "</ul>")
    if (m.get("notification_window") or {}).get("unchecked"):
        parts.append("<p>Notification timing could not be verified. Unchecked callbacks are excluded from the in-window count.</p>")
    if (attempt := m.get("attempt")) and attempt.get("status") != "completed":
        status = str(attempt["status"]).replace("_", " ").capitalize()
        parts.append(f"<p><b>{e(status)}.</b> {e(attempt.get('next_action'))}</p>")
    counts = m.get("observation_counts") or {}
    rows = [("Android notification callbacks", counts.get("notification_callbacks", 0))]
    if synthetic:
        rows.insert(0, ("Local synthetic payload observations", counts.get("synthetic_payload_observations", 0)))
    else:
        rows[0:0] = [("Captured Firebase SDK payloads", counts.get("primary_fcm_payloads", 0)),
                     ("Secondary Bundle candidates", counts.get("secondary_bundle_candidates", 0))]
    parts += [_table(("Observation type", "Count"), [(label, e(count)) for label, count in rows]),
              "<p class='muted'>Observation counts exclude lifecycle and diagnostic log records. "
              "Android callbacks establish notification posting. FCM origin and lock-screen visibility require separate evidence.</p>",
              "</section>", "<section aria-labelledby='s-test'><h2 id='s-test'>What did we test?</h2>",
              f"<p>{e(exp['description'])}</p>"]
    if m["control"]:
        c = m["control"]
        outcome = {True: "The outcome matched the expectation.",
                   False: "The outcome did not match the expectation.",
                   None: "Compare with other repetitions to evaluate this control."}[c["outcome_matches_expectation"]]
        parts.append(f"<div class='card'><b>Research control: {e(c['label'])}</b><p>{e(c['purpose'])}</p>"
                     f"<p><b>Expected:</b> {e(c['expected_outcome'])}<br><b>Result:</b> {e(outcome)}</p></div>")
    if exp["inputs"]:
        parts += ["<h3>Experimental inputs</h3>", _table(
            ("Input", "Category", "Test value", "Observation status"),
            [(e(i["name"]), e(i["category_label"]), "Private (redacted)" if i["value_redacted"] else e(i["value"]),
              e(_input_status(i, synthetic))) for i in exp["inputs"]])]
    parts += ["</section>", _finding_tables(m, synthetic), _practices(m)]
    sd = m.get("static_dynamic") or {}
    if sd.get("status") == "compared" and sd.get("observed_key_recall_percent") is not None:
        comparison = (f"Static analysis identified {sd['overlap_count']} of the {sd['non_reserved_dynamic_key_count']} "
                      f"relevant payload fields observed during this experiment ({sd['observed_key_recall_percent']:g}%). "
                      "Firebase infrastructure fields are excluded from this comparison.")
    else:
        comparison = "Static/dynamic comparison was unavailable for this experiment."
    report_link = (" <a href='static_report.html'>Open the separate static report</a>." if m.get("static") else "")
    parts += ["<section aria-labelledby='s-static-ref'><h2 id='s-static-ref'>Static/dynamic comparison</h2>"
              f"<p>{e(comparison)}{report_link}</p></section>", _technical(m),
              evidence_files_section(m.get("file_inventory"), m.get("inspection_command"),
                                     current_report="dynamic_report.html"), "</main></body></html>"]
    return "".join(parts)
