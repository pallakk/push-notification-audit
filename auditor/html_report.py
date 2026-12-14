'''Standalone HTML audit reports that leave out private values.'''

from html import escape
from urllib.parse import urlsplit

from auditor.app_identity import resolve_app_identity
from auditor.contract import valid_marker


CSS = '''
* { box-sizing: border-box; }
body {
    margin: 0; background: #f1f5f9; color: #172033;
    font: 15px/1.6 system-ui, sans-serif;
}
main { max-width: 1050px; margin: auto; padding: 32px 18px; }
header {
    background: #142238; color: white;
    padding: 32px; border-radius: 16px;
}
h1 { margin: 0 0 8px; font-size: 30px; }
h2 { margin-top: 0; font-size: 21px; }
h3 { font-size: 16px; }
section {
    background: white; margin-top: 20px;
    padding: 24px; border: 1px solid #dce3eb;
    border-radius: 14px;
}
.muted { color: #64748b; }
header .muted { color: #cbd5e1; }
.metrics {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
}
.metric {
    background: #f8fafc; padding: 16px;
    border: 1px solid #e2e8f0; border-radius: 10px;
}
.metric strong { display: block; font-size: 19px; }
.verdict {
    font-size: 23px; font-weight: bold;
    border-left: 5px solid #64748b; padding: 12px 16px;
    background: #f8fafc;
}
.confirmed { border-color: #dc2626; color: #991b1b; }
.potential { border-color: #d97706; color: #92400e; }
.scoped { border-color: #0d9488; color: #115e59; }
table { width: 100%; border-collapse: collapse; }
td, th {
    padding: 12px; text-align: left;
    border-bottom: 1px solid #e2e8f0;
    vertical-align: top; overflow-wrap: anywhere;
}
th { background: #f8fafc; }
.table-wrap { overflow-x: auto; }
.marker {
    background: #eef2ff; padding: 14px;
    border-radius: 8px; overflow-wrap: anywhere;
}
.notification {
    background: #202124; color: white;
    padding: 20px; border-radius: 14px;
    max-width: 450px; margin: 12px 0;
    overflow-wrap: anywhere;
}
code { overflow-wrap: anywhere; }
summary { cursor: pointer; font-weight: bold; }
footer { margin: 24px 0; color: #64748b; }
@media print {
    body { background: white; }
    section { break-inside: avoid; }
}
'''


INTERPRETATIONS = {
    "Confirmed exposure":
        "Correlated sensitive information was observed at the "
        "monitored live Firebase SDK boundary.",

    "Potential exposure":
        "Sensitive constructed input propagated into an observed "
        "notification. This is not evidence of real FCM delivery.",

    "No exposure observed":
        "The tested sensitive values were not exposed within this "
        "validated controlled experiment. This is not a general "
        "privacy guarantee.",

    "Inconclusive":
        "Available evidence is insufficient for a reliable "
        "privacy conclusion. Do not interpret this as a privacy pass."
}

STATIC_CSS = '''
:root {
    --ink: #2f2632; --muted: #655969; --rule: #ddd0dc;
    --accent: #79395d; --paper: #fffafd; --wash: #f7edf4;
}
* { box-sizing: border-box; }
body {
    margin: 0; color: var(--ink); background: var(--paper);
    font: 16px/1.6 system-ui, sans-serif;
}
main { max-width: 920px; margin: auto; padding: clamp(24px, 7vw, 72px); }
header { border-top: 4px solid var(--accent); padding: 28px 0 24px; }
h1, h2, h3 { font-family: Georgia, serif; line-height: 1.15; }
h1 { margin: 0 0 12px; font-size: clamp(2.15rem, 6vw, 3.5rem); letter-spacing: -.035em; }
h2 { font-size: 1.85rem; margin: 0 0 8px; }
h3 { font-size: 1.2rem; margin-top: 26px; }
p { margin: 0 0 14px; }
.identity, .lede { color: var(--muted); }
.identity { display: flex; flex-wrap: wrap; gap: 6px 20px; }
nav { display: flex; flex-wrap: wrap; gap: 8px 20px; margin-top: 10px; }
a { color: var(--accent); text-underline-offset: .2em; }
section { border-top: 1px solid var(--rule); padding: 26px 0; }
.legend { margin: 20px 0 24px; }
.legend > div {
    display: grid; grid-template-columns: minmax(10rem, 1fr) 2fr;
    gap: 2px 22px; padding: 10px 0; border-bottom: 1px solid var(--rule);
}
dt { font-weight: 650; }
dd { margin: 0; color: var(--muted); }
.legend strong { color: var(--accent); }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid var(--rule); padding: 9px 12px; text-align: left; }
th { background: var(--wash); }
.table-wrap { overflow-x: auto; }
code { font: .88em/1.55 ui-monospace, Consolas, monospace; overflow-wrap: anywhere; }
details { margin-top: 20px; }
details p, details ul { margin: 8px 0; }
summary { cursor: pointer; font-weight: 650; }
a:focus-visible, summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
.next { margin-top: 16px; border-left: 3px solid var(--accent); padding-left: 14px; }
@media (max-width: 560px) {
    .legend > div { grid-template-columns: 1fr; }
}
@media print {
    main { max-width: none; padding: 0; }
    body { background: white; }
    tr, .legend > div { break-inside: avoid; }
}
'''


def e(value):
    if value is None:
        return "Not available"

    return escape(str(value), quote=True)


def readable(value):
    return str(value or "unknown").replace("_", " ").capitalize()


def metric(label, value):
    return (
        '<div class="metric"><span class="muted">'
        + e(label) + '</span><strong>'
        + e(value) + '</strong></div>'
    )


def locations(items):
    if not items:
        return "Not observed"

    return "<br>".join(
        "<code>" + e(item["field"]) + "</code> ("
        + e(item["form"]) + ")"
        for item in items
    )


def table(headers, rows):
    return (
        '<div class="table-wrap"><table><thead><tr>'
        + "".join("<th>" + e(h) + "</th>" for h in headers)
        + "</tr></thead><tbody>"
        + "".join(
            "<tr>"
            + "".join("<td>" + cell + "</td>" for cell in row)
            + "</tr>"
            for row in rows
        )
        + "</tbody></table></div>"
    )


def evidence_files_section(files, command=None, *, current_report=None):
    files = [item for item in (files or ()) if item["filename"] != current_report]
    if not files:
        return ""
    rows = []
    dynamic = current_report == "dynamic_report.html"
    for item in files:
        filename, location = item["filename"], item["location"]
        file_cell = f"<code>{e(location)}</code>"
        if location.rsplit("/", 1)[-1] != filename:
            file_cell = f"<code>{e(filename)}</code><br>{file_cell}"
        if href := item.get("href"):
            file_cell = f'<a href="{e(href)}">{file_cell}</a>'
        if dynamic and item["privacy"].startswith("Private"):
            file_cell += '<br><small>Local private evidence</small>'
        rows.append([file_cell, e(item["purpose"]), e(item["status"])])
    detail = ""
    if any(item["filename"] == "fcm.jsonl" for item in files):
        detail = ('<p>For captured FCM payloads, look for <code>fcm_payload</code> records '
                  'in <code>fcm.jsonl</code>. The private developer report provides a '
                  'Payload explorer for those records.</p>')
    if command:
        detail += f'<p>Generate the private inspector locally<br><code>{e(command)}</code></p>'
    return (
        '<section aria-labelledby="evidence-files"><h2 id="evidence-files">Evidence &amp; Output Files</h2>'
        + ('<p class="lede">File links open local files from this report’s location.</p>' if dynamic else
           '<p class="lede">Output paths are relative to this report folder. Evidence paths are '
           'relative to the repository when a standard run location is known.</p>')
        + table(["File / Path", "Purpose", "Status"], rows)
        + detail + "</section>"
    )


def source_links(static):
    links = []
    for field, label in (("app_homepage", "App homepage"), ("apk_source", "APK source")):
        value = static.get(field)
        if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 for c in value):
            continue
        try:
            url = urlsplit(value)
            valid = url.scheme in {"http", "https"} and url.hostname and url.username is None
        except ValueError:
            continue
        if valid and "\\" not in value:
            links.append(f'<a href="{e(value)}" rel="noreferrer">{label}</a>')
    return '<nav aria-label="App sources">' + "".join(links) + "</nav>" if links else ""


def static_code_location(location):
    label = f"<code>{e(location.get('raw'))}</code>"
    evidence = location.get("dex_evidence") or {}
    if not evidence.get("instructions"):
        return label
    lines = []
    for instruction in evidence["instructions"]:
        offset = instruction.get("offset")
        prefix = f"{offset:#x}: " if isinstance(offset, int) else ""
        lines.append(f"<code>{e(prefix + instruction['opcode'] + ' ' + instruction['operands'])}</code>")
    method = evidence["method"] + evidence.get("descriptor", "")
    return (
        label + "<details><summary>View code evidence</summary>"
        "<p>Selected DEX bytecode instructions. Offsets are in bytes from the start of the method.</p>"
        f"<p>Class <code>{e(evidence['class'])}</code><br>Method <code>{e(method)}</code></p>"
        + "<p>" + "<br>".join(lines) + "</p></details>"
    )


def app_identity_line(app):
    package = f'<code>{e(app["package"])}</code>' if app["package"] else ""
    version = f'<span>Version {e(app["version"])}</span>' if app["version"] else ""
    return f'<div class="identity">{package}{version}</div>' if package or version else ""


def static_only_report(results, files=None, inspection=None):
    apps = [resolve_app_identity(static["package"], name=static.get("app_name"),
                                 version=static.get("app_version")) for static in results]
    title = f'{apps[0]["name"]} notification privacy audit' if len(results) == 1 else "Notification privacy audit"
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>{e(title)} | Static report</title>",
        '<style>' + STATIC_CSS + '</style></head><body><main>',
        f"<header><h1>{e(title)}</h1>",
    ]
    if len(results) > 1:
        parts.append("</header>")
    for static, app in zip(results, apps):
        if len(results) > 1:
            parts.append(f'<section><h2>{e(app["name"])}</h2>')
        parts.extend([app_identity_line(app), source_links(static)])
        if static.get("fixture_origin") == "generated_test_data":
            parts.append('<p class="lede">Generated fixture data (not empirical).</p>')
        if len(results) == 1:
            parts.append("</header><section>")
        parts.extend([
            "<h2>Static APK analysis</h2>",
            '<p class="lede">This analysis inspects the base APK for Firebase message handlers '
            'and keys that their code may read from incoming push notification payloads.</p>',
            '<dl class="legend">',
        ])
        candidates = static.get("candidate_keys") or []
        for label, value, explanation in (
            ("Candidate payload keys", static.get("candidate_count", len(candidates)),
             "Field names found in code that may be used to read incoming values."),
            ("Possible decryption code", static.get("decryption_detected"),
             "References to decryption-related code in the scanned paths. "
             "These cannot establish whether a payload was encrypted."),
            ("Network calls in handler code", static.get("network_calls_detected"),
             "References to networking APIs in the scanned handler paths. "
             "These reveal possible network activity."),
        ):
            if value is True:
                value = "Detected"
            elif value is False:
                value = "None detected"
            parts.append(f"<div><dt>{label}</dt><dd><strong>{e(value)}</strong> · {explanation}</dd></div>")
        parts.append("</dl>")

        if candidates:
            parts.append("<h3>Candidate payload keys</h3>")
            parts.append("<p>The scan looks for string constants used in key lookups, "
                         "or listed in likely notification serializers. These are clues "
                         "about what the app may read.</p>")
            locations_by_key = static.get("key_locations") or {}
            parts.append(table(["Key", "Code locations"], [
                [f"<code>{e(key)}</code>",
                 "<br>".join(static_code_location(location)
                             for location in locations_by_key.get(key, []))
                 or "Not recorded"]
                for key in candidates
            ]))
        else:
            parts.append("<p>No candidate payload keys were found in the scanned code.</p>")

        parts.append("<details><summary>Handler classes and APK identity (SHA-256)</summary>")
        if handlers := static.get("handler_classes"):
            parts.append("<ul>" + "".join(f"<li><code>{e(name)}</code></li>" for name in handlers) + "</ul>")
        else:
            parts.append("<p>No app-specific Firebase handler classes were identified.</p>")
        parts.append(
            '<p>The SHA-256 hash identifies the exact base APK file used for analysis. '
            'Compare hashes to verify that a repeat analysis uses the same file.</p>'
            f'<p><code>{e(static.get("base_apk_sha256"))}</code></p></details></section>'
        )

    parts.append(evidence_files_section(files, inspection, current_report="static_report.html"))
    parts.append(
        '<p class="next">Run a live audit to observe which values reach the monitored Firebase SDK boundary.</p>'
        "</main></body></html>"
    )
    return "\n".join(parts)


def render_attempt(summary, attempt):
    """Render a dynamic attempt independently from the static APK report."""
    heading = readable(attempt["status"])
    evaluation = readable(attempt["dynamic_evaluation"])
    detail = {
        "cancelled": "The researcher stopped preparation before an observation was completed.",
        "onboarding_blocked": "App setup or registration could not be completed.",
        "device_unavailable": "The selected device could not be prepared or reached.",
        "apk_installation_failed": "The app could not be safely installed or its installed identity verified.",
        "instrumentation_failed": "The collectors could not establish an observation window.",
        "observation_interrupted": "The observation ended early. Previously saved records remain available.",
    }.get(attempt["status"], "The audit stopped at the reported stage.")
    panel = (
        f'<section aria-label="Attempt outcome"><h2>{e(heading)}</h2>'
        f'<p>Stage: {e(readable(attempt["stage"]))} · Dynamic evaluation: {e(evaluation)}</p>'
        f'<p>Run ID: <code>{e(attempt["run_id"])}</code></p>'
        + f'<p>{e(detail)}</p>'
        + ('<p>Private diagnostics are saved in <code>attempt.json</code>.</p>' if attempt.get("diagnostics") else "")
        + f'<p class="next">{e(attempt["next_action"])}</p></section>'
    )
    app = resolve_app_identity(attempt.get("package"), name=attempt.get("app_name"),
                               version=attempt.get("app_version"))
    title = f'{app["name"]} notification privacy audit'
    mode = "Synthetic injection attempt" if attempt.get("mode") == "synthetic" else "Live experiment attempt"
    if any(item.get("fixture_origin") == "generated_test_data" for item in summary.get("static_analysis", [])):
        mode += " · Generated fixture data (not empirical)"
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f'<title>{e(title)} | Dynamic report</title><style>{STATIC_CSS}</style></head>'
        f'<body><main><header><h1>{e(title)}</h1>'
        f'{app_identity_line(app)}'
        f'<p class="lede">Dynamic attempt report · {e(mode)}</p></header>'
        f'{panel}'
        + ('<section><h2>Related static analysis</h2><p>Static APK analysis was completed separately: '
           '<a href="static_report.html">open the standalone static report</a>. '
           'Static/dynamic comparison is unavailable because this attempt did not produce comparable payload evidence.</p></section>'
           if summary.get("static_analysis") else '')
        + evidence_files_section(summary.get("file_inventory"), summary.get("inspection_command"),
                                 current_report="dynamic_report.html")
        + "</main></body></html>"
    )


def html_report(summary, run_metadata=None):

    static_results = summary.get("static_analysis", [])
    if static_results and not summary.get("experiments"):
        return static_only_report(static_results, summary.get("file_inventory"))

    metadata = run_metadata or {}

    parts = [
        '<!doctype html><html lang="en"><head>',
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Android Push Privacy Audit</title>',
        '<style>' + CSS + '</style></head><body><main>',
        '<header><div class="muted">RESEARCH PREVIEW 0.1</div>',
        '<h1>Android Push Privacy Audit</h1>',
        '<div>Evidence-based notification privacy findings</div>',
        '</header>'
    ]

    for run in summary.get("experiments", []):

        label = run.get("label", "Inconclusive")

        style = {
            "Confirmed exposure": "confirmed",
            "Potential exposure": "potential",
            "No exposure observed": "scoped"
        }.get(label, "")

        state = run.get("app_state") or "unknown"

        state += (
            " (verified)" if run.get("app_state_verified")
            else " (unverified)"
        )

        parts.extend([
            "<section>",
            "<h2>" + e(run["package"]) + "</h2>",
            '<p class="muted">Run: ' + e(run["run_id"]) + "</p>",
            '<div class="verdict ' + style + '">'
            + e(label) + "</div>",
            "<p>" + e(INTERPRETATIONS.get(
                label, INTERPRETATIONS["Inconclusive"]
            )) + "</p>",
            '<div class="metrics">',
            metric("Audit mode", run.get("delivery_mode")),
            metric("Application version", run.get("app_version")),
            metric("Application state", state),
            metric("Measurement quality", readable(
                run.get("measurement_quality")
            )),
            metric("FCM payloads", run.get("fcm_payloads", 0)),
            metric("Notification callbacks",
                   run.get("notification_callbacks", 0)),
            metric("Measurement problems", run.get("problem_count", 0)),
            metric("Correlated payloads", run.get("correlated_payloads")),
            "</div></section>"
        ])

        # Only validated, generated test values are displayed.
        # Do not copy raw notification text or arbitrary payloads.
        planted = {}

        if (
            metadata.get("run_id") == run.get("run_id")
            and metadata.get("package") == run.get("package")
        ):
            for name, spec in metadata.get(
                "planted_values", {}
            ).items():

                value = spec.get("value")
                category = spec.get("category")

                if valid_marker(value, category):
                    planted[name] = value

        if planted:
            parts.append(
                "<section><h2>Experimental inputs</h2>"
                "<p>Generated test values; inclusion here does not "
                "mean that they were sent or observed.</p>"
            )

            for name, value in planted.items():
                parts.extend([
                    "<h3>" + e(readable(name)) + "</h3>",
                    '<div class="marker">' + e(value) + "</div>"
                ])

            parts.append("</section>")

        rows = []
        matched_notification = []

        for name, finding in run.get(
            "field_findings", {}
        ).items():

            rows.append([
                e(readable(name)),
                e(readable(finding.get("finding"))),
                e(readable(finding.get("expected_representation"))),
                locations(finding.get("payload_locations", [])),
                locations(finding.get("notification_locations", []))
            ])

            if name in planted:

                for hit in finding.get(
                    "notification_locations", []
                ):

                    if hit.get("form") == "plain":
                        matched_notification.append(
                            (hit["field"], planted[name])
                        )

        parts.extend([
            "<section><h2>Sensitive data observations</h2>",
            table(
                ["Test field", "Finding", "Expected representation",
                 "Payload locations", "Notification locations"],
                rows
            ) if rows else
            "<p>No validated field findings available.</p>"
        ])

        if matched_notification:

            parts.extend([
                "<h3>Matched notification content</h3>",
                "<p class='muted'>Reconstruction from matched test "
                "values, not a screenshot or complete notification.</p>",
                '<div class="notification">'
            ])

            for field, value in sorted(set(matched_notification)):
                parts.append(
                    "<div><small>" + e(field) + "</small><br>"
                    + e(value) + "</div>"
                )

            parts.append("</div>")

        verified = run.get("verified_metadata_fields", [])

        if verified:
            parts.append(
                "<h3>Independently verified metadata fields</h3>"
                "<p>" + e(", ".join(verified)) + "</p>"
            )

        parts.append("</section>")

    for static in summary.get("static_analysis", []):

        parts.extend([
            "<section><h2>Static APK analysis</h2>",
            "<h3>" + e(static["package"]) + "</h3>",
            "<p>These are possible code-level data fields, "
            "not proof of actual transmission.</p>",
            '<div class="metrics">',
            metric("Application version", static.get("app_version")),
            metric("Candidate keys", static.get("candidate_count")),
            metric("Decryption indicator",
                   static.get("decryption_detected")),
            metric("Network-call indicator",
                   static.get("network_calls_detected")),
            "</div>",
            "<details open><summary>Candidate payload keys</summary><ul>",
            "".join(
                "<li><code>" + e(key) + "</code></li>"
                for key in static.get("candidate_keys", [])
            ),
            "</ul></details>",
            "<details><summary>Handler classes and APK identity</summary>",
            "<ul>",
            "".join(
                "<li><code>" + e(name) + "</code></li>"
                for name in static.get("handler_classes", [])
            ),
            "</ul><p>Base APK SHA-256:<br><code>"
            + e(static.get("base_apk_sha256"))
            + "</code></p></details></section>"
        ])

    if not summary.get("experiments"):
        parts.append(
            "<section><h2>Static-only audit</h2>"
            "<p>No runtime experiment was performed. "
            "Live privacy exposure cannot be inferred.</p></section>"
        )

    parts.extend([
        "<section><h2>Scope and limitations</h2><ul>",
        "".join(
            "<li>" + e(item) + "</li>"
            for item in summary.get("limitations", [])
        ),
        "</ul><p>Raw evidence remains in the local runs directory. "
        "This report intentionally excludes unrelated private values."
        "</p></section>",
        "<footer>Push Notification Privacy Auditor | "
        "University of Michigan | EECS 498/598</footer>",
        "</main></body></html>"
    ])

    return chr(10).join(parts)
