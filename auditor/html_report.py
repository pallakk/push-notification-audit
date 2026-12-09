'''Standalone, privacy-conscious HTML audit reports.'''

from html import escape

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


def html_report(summary, run_metadata=None):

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
