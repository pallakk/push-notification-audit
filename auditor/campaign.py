"""Consolidated cross-application research campaign (handover section 20).

Campaign file (paths are relative to the campaign file):

    {
      "campaign_name": "Notification privacy in Android health applications",
      "experiments": [
        {"run_path": "./runs/example_run_1",
         "static_path": "./results/example_1/static.json",
         "inputs_path": "./runs/example_run_1/experiment_inputs.json",
         "app_category": "health", "app_name": "Example Health"}
      ],
      "untested_apps": [
        {"package": "com.example.other", "app_name": "Other",
         "app_category": "health", "reason": "App refused to run on the emulator"}
      ]
    }

Failed and untested apps stay in the dataset: dropping hard-to-instrument
apps would bias the results. Every proportion states its denominator.
"""

import csv
import io
import json
from html import escape
from pathlib import Path

from .attempt import load_attempt
from .readable_report import CSS
from .report_model import CATEGORY_LABELS, build_run_model, shareable_model

INSTRUMENTATION_CODES = {
    "SDK_HOOK_NOT_ATTACHED", "INSTRUMENTATION_FAILURE",
    "LISTENER_UNAVAILABLE", "COLLECTOR_NOT_READY",
}
STATUS_ORDER = ["confirmed_exposure", "potential_exposure", "scoped_absence",
                "inconclusive", "not_tested"]
STATUS_LABELS = {
    "confirmed_exposure": "Confirmed exposure",
    "potential_exposure": "Potential exposure",
    "scoped_absence": "Scoped absence of exposure",
    "inconclusive": "Tested but inconclusive",
    "not_tested": "Not tested",
}
VERDICT_STATUS = {
    "Confirmed exposure": "confirmed_exposure",
    "Potential exposure": "potential_exposure",
    "No exposure observed": "scoped_absence",
    "Inconclusive": "inconclusive",
}

EXPERIMENT_COLUMNS = [
    "application_name", "package", "app_category", "app_version", "base_apk_sha256",
    "run_id", "scenario", "delivery_mode", "requested_app_state", "observed_app_state",
    "verdict", "measurement_quality", "correlation_method", "control_type",
    "diagnostic_codes", "evidence_origin", "not_tested_reason", "attempt_status", "failure_stage",
]
FINDING_COLUMNS = [
    "application_name", "package", "app_category", "app_version", "run_id", "scenario",
    "delivery_mode", "requested_app_state", "observed_app_state", "semantic_data_category",
    "experimental_field", "observed_technical_fields", "finding_status",
    "measurement_quality", "evidence_references", "correlation_method",
    "correlation_basis", "relevant_limitations",
]


class CampaignError(ValueError):
    pass


def load_campaign(path):
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise CampaignError(f"Campaign file could not be read: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("experiments"), list):
        raise CampaignError("Campaign needs an 'experiments' list")
    base = path.resolve().parent

    def resolve(value):
        return (base / value).resolve() if value else None

    experiments, attempts = [], []
    for i, exp in enumerate(data["experiments"]):
        if not isinstance(exp, dict) or bool(exp.get("run_path")) == bool(exp.get("attempt_path")):
            raise CampaignError(f"experiments[{i}] needs one run_path or attempt_path")
        if exp.get("attempt_path"):
            try:
                record = load_attempt(resolve(exp["attempt_path"]))
                if record["attempt_schema_version"] != 1 or record["status"] == "completed":
                    raise ValueError("Expected an incomplete audit attempt")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise CampaignError(f"experiments[{i}] has an invalid attempt record") from exc
            attempts.append((exp.get("app_category") or "uncategorized", record,
                             resolve(exp["attempt_path"])))
            continue
        run = resolve(exp["run_path"])
        if not (run / "run.json").is_file():
            raise CampaignError(f"experiments[{i}]: {exp['run_path']} has no run.json")
        static = resolve(exp.get("static_path"))
        if static is not None and not static.is_file():
            raise CampaignError(f"experiments[{i}]: static_path not found")
        inputs = resolve(exp.get("inputs_path"))
        if inputs is not None and not inputs.is_file():
            raise CampaignError(f"experiments[{i}]: inputs_path not found")
        experiments.append({
            "run_path": run, "static_path": static, "inputs_path": inputs,
            "app_category": exp.get("app_category") or "uncategorized",
            "app_name": exp.get("app_name"),
        })
    untested = []
    for i, app in enumerate(data.get("untested_apps") or []):
        if not isinstance(app, dict) or not app.get("package"):
            raise CampaignError(f"untested_apps[{i}] needs package")
        untested.append({
            "package": app["package"], "app_name": app.get("app_name"),
            "app_category": app.get("app_category") or "uncategorized",
            "reason": app.get("reason") or "Not recorded",
        })
    return {"campaign_name": data.get("campaign_name") or "Untitled campaign",
            "experiments": experiments, "attempts": attempts, "untested_apps": untested}


def _fraction(numerator, denominator, what_num, what_den):
    return {
        "numerator": numerator, "denominator": denominator,
        "percent": round(100 * numerator / denominator, 1) if denominator else None,
        "description": f"{what_num} out of {what_den}",
    }


def build_campaign(campaign, models=None):
    """Aggregate shareable models. models: list of (experiment, private model)."""
    if models is None:
        models = [(exp, build_run_model(exp["run_path"], exp["static_path"],
                                        exp["inputs_path"])) for exp in campaign["experiments"]]
    experiments, findings = [], []
    app_runs = {}

    for exp, model in models:
        share = shareable_model(model)
        name = exp.get("app_name") or share["app"]["name"] or share["app"]["package"]
        package = share["app"]["package"]
        status = VERDICT_STATUS.get(share["verdict"], "inconclusive")
        codes = [d["code"] for d in share["diagnostics"]]
        experiments.append({
            "application_name": name, "package": package,
            "app_category": exp["app_category"], "app_version": share["app"]["version"],
            "base_apk_sha256": share["technical"]["base_apk_sha256"],
            "run_id": share["run_id"], "scenario": share["experiment"]["scenario"],
            "delivery_mode": share["experiment"]["delivery_mode"],
            "requested_app_state": share["experiment"]["requested_app_state"],
            "observed_app_state": share["experiment"]["observed_app_state"],
            "verdict": share["verdict"], "measurement_quality": share["measurement_quality"],
            "correlation_method": share["correlation_method"],
            "control_type": (share["control"] or {}).get("control_type"),
            "diagnostic_codes": codes, "evidence_origin": share["evidence_origin"],
            "not_tested_reason": None,
            "_status": status, "_semantic": set(), "_tested_categories":
                {i["category"] for i in share["experiment"]["inputs"]},
        })
        app_runs.setdefault(package, {"name": name, "category": exp["app_category"],
                                      "runs": []})["runs"].append(experiments[-1])
        for group in share["findings"]:
            for f in group["fields"]:
                refs = [f"{r['source_file']}:{r['line_number']}" for r in f["evidence_refs"]
                        if r["evidence_role"] in ("primary_sdk_payload", "synthetic_notification")]
                if f["status"] in ("confirmed_exposure", "independently_verified", "potential_exposure"):
                    experiments[-1]["_semantic"].add(group["category"])
                findings.append({
                    "application_name": name, "package": package,
                    "app_category": exp["app_category"], "app_version": share["app"]["version"],
                    "run_id": share["run_id"], "scenario": share["experiment"]["scenario"],
                    "delivery_mode": share["experiment"]["delivery_mode"],
                    "requested_app_state": share["experiment"]["requested_app_state"],
                    "observed_app_state": share["experiment"]["observed_app_state"],
                    "semantic_data_category": group["category"],
                    "experimental_field": f["name"],
                    "observed_technical_fields": f["technical_payload_fields"],
                    "finding_status": f["status"],
                    "measurement_quality": share["measurement_quality"],
                    "evidence_references": sorted(set(refs)),
                    "correlation_method": share["correlation_method"],
                    "correlation_basis": f["correlation_basis"],
                    "relevant_limitations": [
                        l for l in share["limitations"]
                        if "notification" in l.lower() or "boundary" in l.lower()][:3],
                })

    unattributed_attempts = 0
    for category, record, _ in campaign.get("attempts", []):
        package = record.get("package")
        row = {
            "application_name": record.get("app_name") or package,
            "package": package, "app_category": category, "app_version": record.get("app_version"),
            "base_apk_sha256": record.get("base_apk_sha256"), "run_id": record.get("run_id"),
            "delivery_mode": record.get("mode"),
            "verdict": ("Not evaluated" if record.get("dynamic_evaluation") == "not_evaluated"
                        else "Inconclusive"),
            "measurement_quality": "inconclusive", "attempt_status": record.get("status"),
            "failure_stage": record.get("stage"), "diagnostic_codes": [],
            "_status": "inconclusive", "_semantic": set(), "_tested_categories": set(),
        }
        experiments.append(row)
        if package:
            app_runs.setdefault(package, {"name": row["application_name"], "category": category,
                                         "runs": []})["runs"].append(row)
        else:
            unattributed_attempts += 1

    for app in campaign["untested_apps"]:
        experiments.append({
            "application_name": app["app_name"] or app["package"], "package": app["package"],
            "app_category": app["app_category"], "app_version": None, "base_apk_sha256": None,
            "run_id": None, "scenario": None, "delivery_mode": None,
            "requested_app_state": None, "observed_app_state": None,
            "verdict": "Not tested", "measurement_quality": None, "correlation_method": None,
            "control_type": None, "diagnostic_codes": [], "evidence_origin": None,
            "not_tested_reason": app["reason"], "_status": "not_tested", "_semantic": set(),
            "_tested_categories": set(),
        })
        app_runs.setdefault(app["package"], {"name": app["app_name"] or app["package"],
                                             "category": app["app_category"], "runs": []})["runs"].append(experiments[-1])

    # One outcome per app: the strongest established result across its runs.
    apps = []
    for package, info in sorted(app_runs.items()):
        statuses = [r["_status"] for r in info["runs"]]
        best = min(statuses, key=STATUS_ORDER.index)
        apps.append({
            "package": package, "application_name": info["name"],
            "app_category": info["category"], "outcome": best,
            "outcome_label": STATUS_LABELS[best], "runs": len([r for r in info["runs"] if r["run_id"]]),
            "exposed_data_categories": sorted(set().union(*[r["_semantic"] for r in info["runs"]])),
            "tested_data_categories": sorted(set().union(*[r["_tested_categories"] for r in info["runs"]])),
            "instrumentation_failures": sum(
                bool(INSTRUMENTATION_CODES & set(r["diagnostic_codes"])) for r in info["runs"]),
        })

    attempted = len(apps)
    measured = [a for a in apps if a["outcome"] not in ("inconclusive", "not_tested")]
    confirmed = [a for a in apps if a["outcome"] == "confirmed_exposure"]
    runs = [e for e in experiments if e["run_id"]]

    by_category = {}
    for a in apps:
        row = by_category.setdefault(a["app_category"], {s: 0 for s in STATUS_ORDER})
        row[a["outcome"]] += 1

    semantic = {}
    for a in apps:
        for c in a["exposed_data_categories"]:
            semantic[c] = semantic.get(c, 0) + 1

    origins = sorted({e["evidence_origin"] for e in runs if e.get("evidence_origin")})
    aggregates = {
        "apps_attempted": attempted,
        "apps_successfully_measured": len(measured),
        "runs": sum(not r.get("attempt_status") for r in runs),
        "incomplete_attempt_records": len(campaign.get("attempts", [])),
        "unattributed_attempts": unattributed_attempts,
        "runs_with_instrumentation_failure": sum(
            bool(INSTRUMENTATION_CODES & set(e["diagnostic_codes"])) for e in runs),
        "outcome_counts": {s: sum(a["outcome"] == s for a in apps) for s in STATUS_ORDER},
        "confirmed_among_measured": _fraction(
            len(confirmed), len(measured), "apps with confirmed exposure",
            "apps successfully measured"),
        "confirmed_among_attempted": _fraction(
            len(confirmed), attempted, "apps with confirmed exposure",
            "all attempted apps (including untested and inconclusive)"),
        "by_app_category": by_category,
        "apps_with_exposed_data_category": {
            c: _fraction(n, len(measured),
                         f"apps with {CATEGORY_LABELS.get(c, c).lower()} exposed",
                         "apps successfully measured") for c, n in sorted(semantic.items())},
    }

    warnings = []
    if any(o != "original" for o in origins):
        warnings.append("This campaign includes generated or sanitized fixture evidence. "
                        "Do not include it in empirical research results.")
    warnings.append("A scoped absence applies only to the tested scenario and is not a "
                    "general privacy rating of the app.")

    clean = [{k: v for k, v in e.items() if not k.startswith("_")} for e in experiments]
    return {
        "campaign_schema_version": 1,
        "campaign_name": campaign["campaign_name"],
        "evidence_origins": origins,
        "warnings": warnings,
        "aggregates": aggregates,
        "apps": apps,
        "experiments": clean,
        "findings": findings,
    }


def _csv_cell(value):
    if isinstance(value, (list, tuple, set)):
        value = "; ".join(str(v) for v in value)
    if value is None:
        return ""
    text = str(value)
    # Prevent spreadsheet formula injection.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def to_csv(rows, columns):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(row.get(c)) for c in columns])
    return buffer.getvalue()


def render_campaign(data):
    def e(v):
        if isinstance(v, list):
            v = ", ".join(map(str, v))
        return escape("" if v is None else str(v))

    def cats(values):
        return e([CATEGORY_LABELS.get(v, v) for v in values])
    agg = data["aggregates"]

    def frac(f):
        pct = "n/a" if f["percent"] is None else f"{f['percent']}%"
        return f"{f['numerator']} / {f['denominator']} ({pct}): {e(f['description'])}"

    cat_rows = "".join(
        f"<tr><td>{e(c)}</td>" + "".join(f"<td>{row[s]}</td>" for s in STATUS_ORDER) + "</tr>"
        for c, row in sorted(agg["by_app_category"].items()))
    app_rows = "".join(
        f"<tr><td>{e(a['application_name'])}<br><code>{e(a['package'])}</code></td><td>{e(a['app_category'])}</td>"
        f"<td>{e(a['outcome_label'])}</td><td>{a['runs']}</td><td>{cats(a['tested_data_categories'])}</td>"
        f"<td>{cats(a['exposed_data_categories'])}</td><td>{a['instrumentation_failures']}</td></tr>"
        for a in data["apps"])
    exp_rows = "".join(
        f"<tr><td><code style='white-space:nowrap'>{e(x['run_id'] or '—')}</code></td><td>{e(x['application_name'])}</td>"
        f"<td>{e(x.get('scenario'))}</td><td>{e(x['delivery_mode'])}</td><td>{e(x.get('requested_app_state'))}</td>"
        f"<td>{e(x['verdict'])}</td><td>{e(x['measurement_quality'])}</td>"
        f"<td>{e(x.get('attempt_status') or x.get('not_tested_reason') or x['diagnostic_codes'])}</td></tr>"
        for x in data["experiments"])
    sem_rows = "".join(f"<li>{frac(f)}</li>" for f in agg["apps_with_exposed_data_category"].values())
    return "".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{e(data['campaign_name'])}</title><style>{CSS}</style></head><body><main>",
        f"<header><div class='kicker'>Research campaign</div><h1>{e(data['campaign_name'])}</h1></header>",
        "".join(f"<p class='badge' style='color:var(--warn)'>{e(w)}</p>" for w in data["warnings"]),
        "<h2>Summary</h2><div class='grid'>",
        f"<div class='cell'><b>Apps attempted</b>{agg['apps_attempted']}</div>",
        f"<div class='cell'><b>Apps successfully measured</b>{agg['apps_successfully_measured']}</div>",
        f"<div class='cell'><b>Experiment runs</b>{agg['runs']}</div>",
        f"<div class='cell'><b>Incomplete attempts</b>{agg['incomplete_attempt_records']}</div>",
        f"<div class='cell'><b>Attempts without app identity</b>{agg['unattributed_attempts']}</div>",
        f"<div class='cell'><b>Runs with instrumentation failure</b>{agg['runs_with_instrumentation_failure']}</div>",
        "</div><ul>",
        f"<li>{frac(agg['confirmed_among_measured'])}</li>",
        f"<li>{frac(agg['confirmed_among_attempted'])}</li></ul>",
        "<h3>Apps with each exposed data category</h3><ul>", sem_rows or "<li>None</li>", "</ul>",
        "<h2>Outcomes by app category</h2><table><thead><tr><th>Category</th>",
        "".join(f"<th>{e(STATUS_LABELS[s])}</th>" for s in STATUS_ORDER),
        f"</tr></thead><tbody>{cat_rows}</tbody></table>",
        "<p class='muted'>Each app is counted once, by the strongest result across its runs. "
        "Not tested, inconclusive, potential, confirmed and scoped absence are kept separate.</p>",
        "<h2>Applications</h2><table><thead><tr><th>App</th><th>Category</th><th>Outcome</th><th>Runs</th>"
        "<th>Data categories tested</th><th>Exposed categories</th><th>Instrumentation failures</th></tr></thead>"
        f"<tbody>{app_rows}</tbody></table>",
        "<div class='scroll'>",
        "<h2>Experiments</h2><table><thead><tr><th>Run</th><th>App</th><th>Scenario</th><th>Mode</th>"
        "<th>App state</th><th>Verdict</th><th>Quality</th><th>Diagnostics or reason</th></tr></thead>"
        f"<tbody>{exp_rows}</tbody></table></div>",
        "<p class='muted'>Per-run readable reports are in the runs/ folder. Machine-readable exports: "
        "experiments.csv, findings.csv, campaign.json.</p>",
        "</main></body></html>",
    ])
