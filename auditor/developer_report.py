"""Private developer evidence inspector (HTML), rendered from the private model.

Self-contained and offline. Captured payloads and logs are untrusted:
they are embedded as JSON inside a non-executable script element with
every "<", ">" and "&" escaped, and the page inserts them only with
textContent, never innerHTML.
"""

import json
from html import escape

from .readable_report import CSS as BASE_CSS


def embed_json(data):
    """JSON that cannot break out of a <script type="application/json">."""
    text = json.dumps(data, ensure_ascii=False, default=str)
    return (text.replace("&", "\\u0026").replace("<", "\\u003c")
            .replace(">", "\\u003e").replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


CSS = BASE_CSS + """
main{max-width:1200px}
.warn{border:2px solid var(--bad);border-radius:8px;padding:10px 14px;background:#fff6f5;margin:10px 0}
nav[role=tablist]{display:flex;flex-wrap:wrap;gap:4px;margin:14px 0;border-bottom:1px solid var(--line)}
nav button{font:inherit;border:1px solid var(--line);border-bottom:0;background:var(--soft);padding:6px 12px;border-radius:8px 8px 0 0;cursor:pointer}
nav button[aria-selected=true]{background:#fff;font-weight:700;border-color:var(--fg)}
.panel[hidden]{display:none}
.rec{border:1px solid var(--line);border-radius:8px;margin:8px 0}
.rec>.head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 10px;background:var(--soft);border-radius:8px 8px 0 0}
.rec .body{padding:6px 10px;overflow-x:auto}
.leaf{display:grid;grid-template-columns:minmax(180px,2fr) 70px minmax(200px,4fr) 150px auto;gap:6px;border-bottom:1px dotted var(--line);padding:3px 0;font-size:.9rem}
.leaf .v{white-space:pre-wrap;word-break:break-all;font-family:ui-monospace,Menlo,Consolas,monospace}
.hit{background:#fff3cd;outline:1px solid #e0b400}
button.small{font-size:.8rem;padding:2px 8px;border:1px solid var(--line);border-radius:6px;background:#fff;cursor:pointer}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0}
input[type=search],select{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:6px}
pre{white-space:pre-wrap;word-break:break-all;background:var(--soft);padding:10px;border-radius:8px;max-height:420px;overflow:auto}
"""

SCRIPT = r"""
(function(){
'use strict';
const D = JSON.parse(document.getElementById('evidence-data').textContent);
const $ = (tag, attrs, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') el.className = v; else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  for (const kid of kids) if (kid != null) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
};
const str = v => typeof v === 'string' ? v : JSON.stringify(v);
const copy = text => {
  if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).catch(()=>{}); return; }
  const t = $('textarea', {}); t.value = text; document.body.append(t); t.select();
  try { document.execCommand('copy'); } catch (e) {} t.remove();
};
const copyBtn = (label, getText) => $('button', {class:'small', type:'button', onclick: () => copy(getText())}, label);

// Tabs (keyboard: arrow keys move between tabs).
const tabs = [...document.querySelectorAll('nav [role=tab]')];
const show = tab => {
  tabs.forEach(t => { const on = t === tab; t.setAttribute('aria-selected', on); t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute('aria-controls')).hidden = !on; });
  tab.focus();
};
tabs.forEach((t, i) => {
  t.addEventListener('click', () => show(t));
  t.addEventListener('keydown', ev => {
    if (ev.key === 'ArrowRight') show(tabs[(i + 1) % tabs.length]);
    if (ev.key === 'ArrowLeft') show(tabs[(i - 1 + tabs.length) % tabs.length]);
  });
});
const goto = (panel, id) => {
  show(document.querySelector(`[aria-controls="${panel}"]`));
  const el = document.getElementById(id); if (el) { el.scrollIntoView(); el.classList.add('hit'); el.focus(); }
};

// Classification lookup by payload path (relative to extras).
const cls = {}; for (const row of D.field_classification) cls[row.field_path.join('\u0000')] = row;
const refsByRecord = {};
for (const g of D.findings) for (const f of g.fields) for (const r of f.evidence_refs.concat(f.excluded_evidence_refs || [])) {
  const key = r.source_file + ':' + r.line_number; (refsByRecord[key] = refsByRecord[key] || []).push({field: f.name, ref: r});
}
const statusFilter = {verified: ['verified_experimental_match','independently_verified'],
  suspected: ['heuristic_candidate','researcher_annotated'], unclassified: ['unclassified'], infrastructure: ['infrastructure']};

function leaves(value, path, out) {
  if (value && typeof value === 'object' && Object.keys(value).length) {
    for (const [k, v] of Object.entries(value)) leaves(v, path.concat(Array.isArray(value) ? Number(k) : k), out);
  } else out.push([path, value]);
  return out;
}

// ---- Payload explorer
function renderPayloads() {
  const list = document.getElementById('payload-list');
  const q = document.getElementById('payload-q').value.toLowerCase();
  const filter = document.getElementById('payload-filter').value;
  list.replaceChildren();
  let shown = 0;
  for (const item of D.fcm_records) {
    const rec = item.record || {};
    if (!['fcm_payload', 'fcm_bundle_candidate'].includes(rec.event)) continue;
    const extras = (rec.payload && rec.payload.extras) || {};
    const key = item.source_file + ':' + item.line_number;
    const matched = refsByRecord[key] || [];
    let rows = leaves(extras, [], []);
    if (filter === 'matched') rows = rows.filter(([p]) => matched.some(m => (m.ref.field_path || []).slice(2).join('\u0000') === p.join('\u0000')));
    else if (filter !== 'all') rows = rows.filter(([p]) => { const c = cls[p.join('\u0000')]; return c && statusFilter[filter].includes(c.evidence_status); });
    if (q) rows = rows.filter(([p, v]) => p.join('.').toLowerCase().includes(q) || str(v).toLowerCase().includes(q));
    if (!rows.length) continue;
    shown++;
    const head = $('div', {class:'head'},
      $('b', {text: rec.event === 'fcm_payload' ? 'Primary Firebase SDK payload' : 'Secondary Bundle candidate'}),
      $('code', {text: `${item.source_file} line ${item.line_number}`}),
      $('span', {class:'muted', text: rec.timestamp || ''}),
      $('span', {class:'muted', text: rec.instrumentation_source || ''}),
      rec.payload && rec.payload.truncated ? $('span', {class:'badge', text:'Capture truncated'}) : null,
      matched.length ? $('span', {class:'badge', text: 'Matches: ' + [...new Set(matched.map(m => m.field))].join(', ')}) : null,
      copyBtn('Copy record', () => JSON.stringify(rec, null, 2)));
    const body = $('div', {class:'body'},
      $('div', {class:'leaf muted'}, $('b', {text:'Field path'}), $('b', {text:'Type'}), $('b', {text:'Captured value'}), $('b', {text:'Status'}), $('span')));
    for (const [p, v] of rows) {
      const c = cls[p.join('\u0000')] || {};
      const isHit = matched.some(m => (m.ref.field_path || []).slice(2).join('\u0000') === p.join('\u0000'));
      body.append($('div', {class: 'leaf' + (isHit ? ' hit' : '')},
        $('code', {text: p.join(' › ')}),
        $('span', {text: v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v}),
        $('span', {class:'v', text: str(v)}),
        $('span', {text: (c.evidence_status || 'unclassified').replace(/_/g, ' ')}),
        copyBtn('Copy', () => str(v))));
    }
    list.append($('div', {class:'rec', id: 'rec-' + item.source_file + '-' + item.line_number, tabindex: '-1'}, head, body));
  }
  document.getElementById('payload-count').textContent = shown + ' record(s) shown';
}

// ---- Match explanation
function renderMatches() {
  const host = document.getElementById('match-list');
  for (const g of D.findings) for (const f of g.fields) {
    const card = $('div', {class:'card'}, $('h3', {text: `${f.name} (${g.category_label})`}),
      $('p', {}, $('b', {text: f.status_label + '. '}), f.explanation));
    const input = (D.inputs || []).find(i => i.name === f.name);
    if (input) card.append($('p', {class:'muted', text: `Investigated value: ${str(input._value)} · policy ${input.match_policy} · entry: ${input.entry}`}));
    if (f.correlation_basis.length) card.append($('p', {class:'muted', text: 'Correlation basis: ' + f.correlation_basis.join(', ')}));
    const table = $('table', {}, $('thead', {}, $('tr', {}, ...['Record','Role','Field','Match','Strength','In window','Limitations',''].map(h => $('th', {text:h})))));
    const tb = $('tbody'); table.append(tb);
    for (const r of f.evidence_refs.concat(f.excluded_evidence_refs || [])) {
      const panel = r.source_file === 'notifications.jsonl' ? 'p-notifications' : 'p-payloads';
      tb.append($('tr', {},
        $('td', {}, $('code', {text: `${r.source_file} line ${r.line_number}`})),
        $('td', {text: r.evidence_role.replace(/_/g, ' ')}),
        $('td', {}, $('code', {text: (r.field_path || []).join(' › ')})),
        $('td', {text: r.match_type || ''}),
        $('td', {text: r.match_strength || (r.match_type === 'exact_marker' ? 'strong' : '')}),
        $('td', {text: r.within_observation_window === true ? 'yes' : r.within_observation_window === false ? 'NO (excluded)' : 'not checked'}),
        $('td', {text: (r.capture_limitations || []).join('; ')}),
        $('td', {}, $('button', {class:'small', type:'button', onclick: () => goto(panel, 'rec-' + r.source_file + '-' + r.line_number)}, 'Go to record'))));
    }
    if (f.evidence_refs.length || (f.excluded_evidence_refs || []).length) card.append(table);
    host.append(card);
  }
}

// ---- Notifications
function renderNotifications() {
  const host = document.getElementById('notification-list');
  const fields = ['title','text','bigText','subText','textLines','notificationKey','key'];
  for (const item of D.notification_records) {
    const rec = item.record || {};
    if (!['notification_posted','notification_removed'].includes(rec.event)) continue;
    const matched = refsByRecord[item.source_file + ':' + item.line_number] || [];
    const body = $('div', {class:'body'});
    for (const f of fields) if (rec[f] != null) {
      const isHit = matched.some(m => (m.ref.field_path || []).join('\u0000') === f);
      body.append($('div', {class:'leaf' + (isHit ? ' hit' : '')}, $('code', {text:f}), $('span'), $('span', {class:'v', text: str(rec[f])}), $('span', {text: isHit ? 'matches ' + matched.map(m=>m.field).join(', ') : ''}), copyBtn('Copy', () => str(rec[f]))));
    }
    host.append($('div', {class:'rec', id: 'rec-' + item.source_file + '-' + item.line_number, tabindex:'-1'},
      $('div', {class:'head'}, $('b', {text: rec.event}), $('code', {text: `${item.source_file} line ${item.line_number}`}),
        $('span', {class:'muted', text: (rec.timestamp || '') + ' (device clock)'}), rec.package ? $('span', {class:'muted', text: rec.package}) : null,
        copyBtn('Copy record', () => JSON.stringify(rec, null, 2))), body));
  }
  if (!host.children.length) host.append($('p', {class:'muted', text:'No notification callbacks were recorded.'}));
}

// ---- Primary vs secondary
function renderPairs() {
  const host = document.getElementById('pair-list');
  if (!D.primary_secondary.length) { host.append($('p', {class:'muted', text:'No payloads could be associated by message ID.'})); return; }
  D.primary_secondary.forEach((p, i) => {
    const card = $('div', {class:'card'}, $('h3', {text: `Message ${i + 1} (associated by ${p.correlation_basis})`}),
      $('p', {text: `Primary records: ${p.primary.map(x => 'line ' + x.line_number).join(', ') || 'none'} · Secondary records: ${p.secondary.map(x => 'line ' + x.line_number).join(', ') || 'none'}`}));
    if (p.primary.length && p.secondary.length) {
      card.append($('p', {text: p.exact_agreement ? 'The two hooks recorded identical fields and values.' : 'The two hooks differ.'}),
        $('p', {class:'muted', text: 'Shared fields: ' + (p.shared_fields.join(', ') || 'none')}),
        $('p', {class:'muted', text: 'Only in primary: ' + (p.primary_only.join(', ') || 'none')}),
        $('p', {class:'muted', text: 'Only in secondary: ' + (p.secondary_only.join(', ') || 'none')}),
        $('p', {class:'muted', text: 'Different values: ' + (p.differing_values.join(', ') || 'none')}));
      if (p.primary.concat(p.secondary).some(x => x.truncated)) card.append($('p', {class:'badge', text:'Capture truncated in at least one hook'}));
    } else card.append($('p', {text: p.primary.length ? 'Observed by the primary hook only.' : 'Candidate only: observed by the secondary hook only. This does not establish FCM origin.'}));
    card.append($('p', {class:'muted', text:'Agreement between two hooks is supporting evidence, not independent proof of provider-side behavior.'}));
    host.append(card);
  });
}

// ---- Timeline
function renderTimeline() {
  const host = document.getElementById('timeline-body');
  for (const e of D.timeline.entries) host.append($('tr', {},
    $('td', {}, $('code', {text: e.timestamp || 'no timestamp'})), $('td', {text: e.clock}),
    $('td', {text: e.label}), $('td', {}, $('code', {text: e.source + (e.line_number ? ' line ' + e.line_number : '')}))));
}

// ---- Fields
function renderFields() {
  const host = document.getElementById('field-body');
  for (const r of D.field_classification) host.append($('tr', {},
    $('td', {}, $('code', {text: r.field_path.join(' › ')})), $('td', {text: r.suggested_meaning}),
    $('td', {text: r.semantic_category}), $('td', {text: r.evidence_status.replace(/_/g, ' ')}),
    $('td', {text: r.value_types.join(', ')}), $('td', {text: `${r.observed_in.primary} / ${r.observed_in.secondary}`}),
    $('td', {text: r.note || ''})));
}

// ---- Static
function renderStatic() {
  const host = document.getElementById('static-body');
  if (!D.static) { host.append($('p', {class:'muted', text:'No static analysis was supplied.'})); return; }
  const dyn = new Set(((D.static_dynamic || {}).rows || []).filter(r => r.dynamic_observation === 'observed').map(r => r.field));
  const t = $('table', {}, $('thead', {}, $('tr', {}, ...['Key','Class','Method','Discovery','Handler','Observed in this run'].map(h => $('th', {text:h})))));
  const tb = $('tbody'); t.append(tb);
  for (const k of D.static.keys) {
    const locs = k.locations.length ? k.locations : [{}];
    for (const l of locs) tb.append($('tr', {}, $('td', {}, $('code', {text:k.key})), $('td', {}, $('code', {text: l.class || ''})),
      $('td', {text: l.method || ''}), $('td', {text: (l.discovery || '').replace(/_/g, ' ')}), $('td', {text: l.handler_association ? 'yes' : ''}),
      $('td', {text: k.reserved_infrastructure ? 'reserved' : dyn.has(k.key) ? 'yes' : 'no'})));
  }
  host.append(t);
  for (const [label, items] of [['Decryption-related code', D.static.decryption_evidence], ['Network calls in handler', D.static.network_evidence]])
    if (items && items.length) host.append($('h3', {text: label}), $('pre', {text: items.join('\n')}));
  const sd = D.static_dynamic;
  if (sd && sd.status === 'compared') {
    host.append($('h3', {text:'Observed fields missed by static analysis'}), $('p', {text: sd.dynamic_only_keys.join(', ') || 'none'}),
      $('h3', {text:'Static candidates not observed in this experiment'}), $('p', {text: sd.static_only_keys.join(', ') || 'none'}),
      $('p', {class:'muted', text: sd.interpretation}));
  }
  host.append($('ul', {class:'muted'}, ...D.static.limitations.map(l => $('li', {text:l}))));
}

// ---- Environment, diagnostics, logs
function renderEnv() {
  document.getElementById('env-tech').textContent = JSON.stringify(D.technical, null, 2);
  document.getElementById('env-run').textContent = JSON.stringify(D.run_json, null, 2);
  for (const [id, value] of [['env-trigger', D.trigger], ['env-injection', D.injection], ['env-metadata', D.metadata_validation], ['env-inputs', D.inputs_private]])
    document.getElementById(id).textContent = value ? JSON.stringify(value, null, 2) : 'Not present';
}
function renderDiag() {
  const host = document.getElementById('diag-body');
  for (const d of D.diagnostics) host.append($('div', {class:'card'}, $('b', {text: `${d.title} (${d.code}, ${d.severity})`}),
    $('p', {text: d.explanation}), $('p', {text: 'Effect: ' + d.effect_on_interpretation}), $('p', {text: 'Next steps: ' + d.next_steps})));
  document.getElementById('diag-raw').textContent = JSON.stringify({diagnostic_details: D.diagnostic_details, run_errors: D.run_errors,
    evidence_issues: D.evidence_issues, instrumentation_errors: D.instrumentation_errors}, null, 2);
  const logs = document.getElementById('diag-logs');
  const names = Object.keys(D.logs);
  if (!names.length) logs.append($('p', {class:'muted', text:'No log files were found in the run folder.'}));
  for (const n of names) logs.append($('h3', {text: n + (D.logs[n].truncated ? ' (first 200 KB)' : '')}), $('pre', {text: D.logs[n].text}));
}

document.getElementById('payload-q').addEventListener('input', renderPayloads);
document.getElementById('payload-filter').addEventListener('change', renderPayloads);
renderPayloads(); renderMatches(); renderNotifications(); renderPairs(); renderTimeline(); renderFields(); renderStatic(); renderEnv(); renderDiag();
function openRecordLink() {
  const match = /^#(rec-(fcm|notifications)\.jsonl-\d+)$/.exec(window.location.hash);
  if (!match || !document.getElementById(match[1])) return;
  goto(match[2] === 'fcm' ? 'p-payloads' : 'p-notifications', match[1]);
}
openRecordLink();
window.addEventListener('hashchange', openRecordLink);
})();
"""

PANELS = [
    ("p-matches", "Findings and matches"),
    ("p-payloads", "Payload explorer"),
    ("p-notifications", "Notifications"),
    ("p-pairs", "Primary vs secondary"),
    ("p-timeline", "Timeline"),
    ("p-fields", "Field classification"),
    ("p-static", "Static analysis"),
    ("p-env", "Environment"),
    ("p-diag", "Diagnostics and logs"),
]


def developer_data(model):
    p = model["private"]
    findings = [{
        "category_label": g["category_label"],
        "fields": [{
            "name": f["name"], "status_label": f["status_label"], "explanation": f["explanation"],
            "correlation_basis": f["correlation_basis"], "evidence_refs": f["evidence_refs"],
            "excluded_evidence_refs": f["excluded_evidence_refs"],
        } for f in g["fields"]],
    } for g in model["findings"]]
    return {
        "findings": findings,
        "inputs": model["experiment"]["inputs"],
        "fcm_records": p["fcm_records"],
        "notification_records": p["notification_records"],
        "field_classification": p["field_classification"],
        "primary_secondary": p["primary_secondary"],
        "timeline": p["timeline"],
        "static": model.get("static"),
        "static_dynamic": model.get("static_dynamic"),
        "technical": model["technical"],
        "run_json": p["run_json"], "trigger": p["trigger"], "injection": p["injection"],
        "metadata_validation": p["metadata_validation"], "inputs_private": p["inputs"],
        "diagnostics": model["diagnostics"], "diagnostic_details": p["diagnostic_details"],
        "run_errors": p["run_errors"], "evidence_issues": p["evidence_issues"],
        "instrumentation_errors": p["instrumentation_errors"], "logs": p["logs"],
    }


def render_developer(model):
    data = developer_data(model)
    nav = "".join(
        f'<button type="button" role="tab" id="t-{pid}" aria-controls="{pid}" '
        f'aria-selected="{"true" if i == 0 else "false"}" tabindex="{0 if i == 0 else -1}">{escape(label)}</button>'
        for i, (pid, label) in enumerate(PANELS))

    def panel(pid, inner, first=False):
        return (f'<section class="panel" role="tabpanel" id="{pid}" aria-labelledby="t-{pid}"'
                f'{"" if first else " hidden"}>{inner}</section>')

    body = [
        panel("p-matches", "<h2>Findings and match explanation</h2>"
              f"<p><b>{escape(str(model['verdict']))}</b> · quality <code>{escape(str(model['measurement_quality']))}</code>. "
              f"{escape(model['verdict_text'])}</p><div id='match-list'></div>", True),
        panel("p-payloads", "<h2>Runtime payload explorer</h2>"
              "<p class='muted'>All captured fields of the selected evidence, not only matched fields. "
              "A captured record is not necessarily the complete server payload; capture limits apply. "
              "Values are shown as captured; Android types are not inferred.</p>"
              "<div class='controls'><label>Search <input type='search' id='payload-q' placeholder='field name or value'></label>"
              "<label>Show <select id='payload-filter'><option value='all'>All fields</option>"
              "<option value='matched'>Experimental matches</option><option value='verified'>Verified sensitive</option>"
              "<option value='suspected'>Suspected sensitive</option><option value='unclassified'>Unclassified</option>"
              "<option value='infrastructure'>Infrastructure</option></select></label>"
              "<span id='payload-count' class='muted' aria-live='polite'></span></div><div id='payload-list'></div>"),
        panel("p-notifications", "<h2>Notification evidence</h2><p class='muted'>Kept separate from incoming FCM "
              "evidence. Timestamps are from the device clock.</p><div id='notification-list'></div>"),
        panel("p-pairs", "<h2>Primary and secondary instrumentation</h2><div id='pair-list'></div>"),
        panel("p-timeline", "<h2>Experiment timeline</h2><p class='muted'>Recorded events only. Host and device "
              f"clocks differ (recorded device offset: {escape(str(model['technical']['device_clock_offset_seconds']))} s).</p>"
              "<table><thead><tr><th>Time</th><th>Clock</th><th>Event</th><th>Source</th></tr></thead><tbody id='timeline-body'></tbody></table>"),
        panel("p-fields", "<h2>Field classification</h2><p class='muted'>Suggestions are deterministic and never "
              "become verified findings on their own. Annotations are stored outside the evidence.</p>"
              "<table><thead><tr><th>Field</th><th>Suggested meaning</th><th>Category</th><th>Evidence status</th>"
              "<th>Types</th><th>Primary / secondary</th><th>Note</th></tr></thead><tbody id='field-body'></tbody></table>"),
        panel("p-static", "<h2>Static evidence explorer</h2><div id='static-body'></div>"),
        panel("p-env", "<h2>Technical environment</h2><h3>Summary</h3><pre id='env-tech'></pre>"
              "<h3>run.json</h3><pre id='env-run'></pre><h3>Sender receipt</h3><pre id='env-trigger'></pre>"
              "<h3>Synthetic injection receipt</h3><pre id='env-injection'></pre>"
              "<h3>Metadata validation (private expected values)</h3><pre id='env-metadata'></pre>"
              "<h3>Experiment inputs (private)</h3><pre id='env-inputs'></pre>"),
        panel("p-diag", "<h2>Diagnostics and original logs</h2><div id='diag-body'></div>"
              "<h3>Raw diagnostic details</h3><pre id='diag-raw'></pre><div id='diag-logs'></div>"),
    ]
    return "".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "script-src 'unsafe-inline'; style-src 'unsafe-inline'\">",
        f"<title>PRIVATE developer evidence report: {escape(str(model['app']['package']))}</title>",
        f"<style>{CSS}</style></head><body><main>",
        "<header><div class='kicker'>Private developer evidence report</div>",
        f"<h1>{escape(str(model['app']['name'] or model['app']['package']))}</h1>",
        f"<div class='muted'>Run <code>{escape(str(model['run_id']))}</code></div>",
        "<div class='warn' role='alert'><b>Private.</b> This report contains complete captured payloads, "
        "logs and private expected values. It may contain sensitive data. Do not distribute it publicly.</div>",
        "</header>",
        f'<nav role="tablist" aria-label="Evidence views">{nav}</nav>',
        "".join(body),
        f'<script type="application/json" id="evidence-data">{embed_json(data)}</script>',
        f"<script>{SCRIPT}</script>",
        "</main></body></html>",
    ])
