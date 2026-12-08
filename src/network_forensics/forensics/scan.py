"""Link a single capture scan to consistent flow findings and portable reports."""

from collections import defaultdict
from dataclasses import dataclass
from html import escape
import json
from time import perf_counter

import numpy as np
import pandas as pd

from network_forensics.forensics.report import wireshark_filter
from network_forensics.forensics.signatures import checksum_diagnostic
from network_forensics.inference.analysis import analyze_models
from network_forensics.inference.ensemble import named_component, policy_components, route_policy, score_policy, validate_component
from network_forensics.models.artifacts import load_model

ML_ONLY = "ML only"
SIGNATURE_ONLY = "Signature only"
BOTH = "Both methods"
UNFLAGGED = "Not flagged"
LIMITED = "Insufficiently analyzed"
ACTION = "Inspect the linked packets and verify the endpoints."


@dataclass
class Scan:
    batch: object
    flows: pd.DataFrame
    findings: pd.DataFrame
    summary: dict
    alerts: list


def scan_capture(source, filename, requests, *, policy=None, mode="recommended", stage=None,
                 signatures=False, signature_settings=None, **kwargs):
    started = perf_counter()
    loader = kwargs.pop("loader", load_model)
    components = policy_components(policy)
    requests = tuple(requests)
    auxiliary = tuple(kwargs.pop("auxiliary", ()))
    paths = {request.path: request.key for request in (*requests, *auxiliary)}

    def checked_loader(path):
        model, metadata = loader(path)
        if mode == "recommended" and policy:
            identity = f"{path.parent.name}/{path.stem}"
            key = paths.get(path)
            if key not in components:
                key = next((alias for alias, bundle in components.items() if bundle == identity), None)
            if key:
                validate_component(policy, key, metadata)
        return model, metadata

    if signatures and signature_settings is None:
        from network_forensics.forensics.suricata_config import resolve
        signature_settings = resolve()
    run_signatures = signatures and signature_settings.ready
    batch = analyze_models(source, filename, requests, loader=checked_loader, stage=stage, allow_partial=True,
                           signatures=run_signatures, signature_settings=signature_settings,
                           auxiliary=auxiliary, **kwargs)
    if signatures and not run_signatures:
        batch.signatures = {"status": "unavailable", "detail": signature_settings.detail, "alerts": []}
    if stage:
        stage("Combining findings", "")
    scores = {}
    counts = (batch.flows["total_fwd_packets"] + batch.flows["total_backward_packets"]).to_numpy()
    singleton = counts == 1
    routing = {"protocol": batch.flows["protocol"].to_numpy(), "packets": counts}
    if mode == "recommended":
        for key, identity in components.items():
            entry = batch.models.get(key) or batch.models.get(identity)
            if entry is not None:
                scores[key] = entry.scores
            elif key in batch.auxiliary_scores:
                scores[key] = batch.auxiliary_scores[key]
        for key, name in (("packet", "packet_ml_score"), ("anomaly", "anomaly_rank")):
            if name in batch.flows and name in batch.capture["auxiliary"]:
                scores[key] = batch.flows[name].to_numpy()
        fused = score_policy(policy, scores, singleton, **routing) if policy else np.full(len(singleton), np.nan)
        threshold = policy["threshold"] if policy else None
    else:
        requested = {request.key for request in requests}
        values = [result.flags for result in batch.models.values()]
        fused = np.mean(values, axis=0) if values and requested == set(batch.models) else np.full(len(singleton), np.nan)
        threshold = 0.5 if mode == "manual_majority" else 1 / len(values) if values else None
    result = consolidate(batch, fused, threshold, policy if mode == "recommended" else None, mode)
    if mode == "recommended" and policy:
        annotate_decisions(result, policy, scores, route_policy(policy, singleton, **routing))
    if stage:
        stage("Preparing the report", "")
    result.summary["analysis_seconds"] = perf_counter() - started
    return result


def decision_threshold(policy, branch, offset):
    key = branch["inputs"][offset]
    return (branch["parameters"][offset][0] if branch["method"] == "vote"
            else named_component(policy, key).get("threshold"))


def annotate_decisions(scan, policy, scores, routes):
    flows = scan.flows
    flows["ensemble_route"] = routes
    positive, available = np.zeros(len(flows), dtype=int), np.zeros(len(flows), dtype=int)
    for branch in policy["branches"]:
        for offset, key in enumerate(branch["inputs"]):
            cutoff = decision_threshold(policy, branch, offset)
            if cutoff is None:
                identity = policy_components(policy)[key]
                model = scan.batch.models.get(identity)
                cutoff = model.summary["threshold"] if model else None
            if key in scores and cutoff is not None:
                applies = (routes == branch["scope"]) & np.isfinite(scores[key])
                available += applies
                positive += applies & (scores[key] >= cutoff)
    flows["component_disagreement"] = (positive > 0) & (positive < available)
    flows["ensemble_suppressed"] = (positive > 0) & flows["ml_flagged"].eq(False).fillna(False).to_numpy(dtype=bool)
    scan.summary["decision_evidence"] = {
        "disagreement": int(flows["component_disagreement"].sum()),
        "suppressed": int(flows["ensemble_suppressed"].sum()),
        "routes": flows["ensemble_route"].value_counts().to_dict(),
    }


def consolidate(batch, scores, threshold, policy, mode):
    flows = batch.flows.copy()
    assessed = np.isfinite(scores)
    ml = assessed & (scores >= threshold) if threshold is not None else np.zeros(len(flows), dtype=bool)
    signature_state = batch.signatures or {"status": "disabled", "alerts": []}
    signature_complete = signature_state["status"] == "complete"
    alerts = signature_state["alerts"] if signature_complete else []
    by_flow, unmatched = defaultdict(list), defaultdict(list)
    known_ids = set(flows["flow_id"])
    for index, alert in enumerate(alerts):
        if checksum_diagnostic(alert):
            continue
        flow_id = alert.get("extracted_flow_id")
        if flow_id in known_ids:
            by_flow[flow_id].append(alert)
        else:
            packet = alert.get("pcap_cnt")
            key = f"frame-{packet}" if type(packet) is int and packet > 0 else f"alert-{index + 1}"
            unmatched[key].append(alert)
    signature = flows["flow_id"].isin(by_flow).to_numpy()
    source = np.select([ml & signature, ml, signature, assessed & (signature_complete or signature_state["status"] == "disabled")],
                       [BOTH, ML_ONLY, SIGNATURE_ONLY, UNFLAGGED], default=LIMITED)
    flows["ensemble_score"] = scores
    flows["ml_flagged"] = pd.Series(ml, index=flows.index, dtype="boolean").where(assessed)
    flows["signature_flagged"] = pd.Series(signature, index=flows.index, dtype="boolean").where(
        pd.Series(signature_complete, index=flows.index))
    flows["finding_source"] = source
    flows["signature_evidence"] = [messages(by_flow.get(flow_id, [])) for flow_id in flows["flow_id"]]
    flagged = ml | signature
    findings = []
    for row in flows.loc[flagged].itertuples(index=False):
        findings.append({"finding": row.flow_id, "description": row.signature_evidence or "ML flagged this connection",
                         "source": row.source_ip, "destination": row.destination_ip, "protocol": row.protocol,
                         "timestamp": row.start_time, "detection": row.finding_source,
                         "ensemble_score": row.ensemble_score, "action": ACTION,
                         "wireshark_filter": wireshark_filter(row._asdict())})
    for identifier, entries in unmatched.items():
        alert = entries[0]
        findings.append({"finding": identifier, "description": messages(entries), "source": alert["src_ip"],
                         "destination": alert["dest_ip"], "protocol": alert["proto"], "timestamp": alert["timestamp"],
                         "detection": "Unmatched signature", "ensemble_score": np.nan, "action": ACTION,
                         "wireshark_filter": alert.get("wireshark_filter")})
    columns = ("finding", "description", "source", "destination", "protocol", "timestamp", "detection",
               "ensemble_score", "action", "wireshark_filter")
    covered = int((assessed | signature_complete).sum())
    counts = {
        "flows": len(flows), "assessed_flows": covered, "ml_assessed_flows": int(assessed.sum()),
        "flagged_flows": int(flagged.sum()), "ml_flagged_flows": int(ml.sum()),
        "ml_only": int((ml & ~signature).sum()), "signature_only": int((signature & ~ml).sum()),
        "both": int((ml & signature).sum()), "unflagged": int((source == UNFLAGGED).sum()),
        "insufficient": int((source == LIMITED).sum()), "unmatched": len(unmatched),
        "flagged_fraction": float(flagged.sum() / covered) if covered else None,
    }
    coverage_limited = (signature_state["status"] in {"unavailable", "failed"} or not len(flows) or not assessed.all()
                        or bool(batch.issues) or batch.capture["supported_packets"] < batch.capture["packets"])
    status = ("Suspicious activity detected" if findings else
              "Analysis completed with limited coverage" if coverage_limited else "No suspicious activity flagged")
    scan_mode = "Hybrid" if signature_state["status"] in {"complete", "failed"} else "ML-only"
    summary = {**batch.capture, "scan_mode": scan_mode, **counts, "status": status, "limited": coverage_limited, "mode": mode,
               "ensemble": policy, "threshold": threshold, "models": {k: v.summary for k, v in batch.models.items()},
               "issues": batch.issues, "signatures": {k: v for k, v in signature_state.items() if k != "alerts"},
               "signature_alerts": len(alerts),
               "limitations": "Findings are leads for review. Scores and lack of flags do not establish safety."}
    return Scan(batch, flows, pd.DataFrame(findings, columns=columns), summary, alerts)


def messages(alerts):
    return " · ".join(dict.fromkeys(str(alert["signature"]) for alert in alerts))


def json_bytes(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()


def export_scan(scan):
    appendix = pd.DataFrame(index=scan.flows.index)
    appendix["flow_id"] = scan.flows["flow_id"]
    for key, result in scan.batch.models.items():
        appendix[f"{key} score"] = result.scores
        appendix[f"{key} flagged"] = result.flags
    for column in ("packet_ml_score", "packet_ml_flag", "anomaly_rank", "anomaly_review"):
        if column in scan.flows:
            appendix[column] = scan.flows[column]
    summary = scan.summary
    signature_status = summary["signatures"]["status"]
    signature_note = {
        "complete": "Completed",
        "disabled": "Disabled by user. Signature detection was not performed.",
        "unavailable": "Unavailable. Signature detection was not performed.",
        "failed": "Failed during execution. No signature findings were included.",
    }[signature_status]
    report_rows = (
        ("Capture", summary["filename"]), ("SHA-256", summary["capture_sha256"]),
        ("Scan mode", summary["scan_mode"]), ("Signature detection", signature_note),
        ("Analysis outcome", summary["status"]), ("Coverage limited", summary["limited"]),
        ("Records read", summary["packets"]), ("Records used for flow extraction", summary["supported_packets"]),
        ("Assessed flows", summary["assessed_flows"]), ("Flows assessed by ML", summary["ml_assessed_flows"]),
        ("Unique flagged flows", summary["flagged_flows"]), ("ML findings", summary["ml_flagged_flows"]),
        ("Unflagged flows", summary["unflagged"]), ("Insufficiently analyzed", summary["insufficient"]),
        ("Elapsed time", f"{summary['analysis_seconds']:.2f} seconds"),
    )
    if signature_status == "complete":
        report_rows += (("Signature-only findings", summary["signature_only"]), ("Flagged by both", summary["both"]),
                        ("Unmatched packet findings", summary["unmatched"]))
    props = "".join(f"<dt>{label}</dt><dd>{escape(str(value))}</dd>" for label, value in report_rows)
    table = scan.findings.head(250).to_html(index=False, escape=True, float_format=lambda value: f"{value:.5f}")
    provenance = escape(json_bytes(summary).decode())
    report = (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        '<title>Network Forensics scan report</title><style>'
        'body{font:16px/1.55 system-ui;margin:2.5rem auto;max-width:78rem;padding:0 1rem;color:#192638;background:#f7f9fc}'
        'h1,h2{letter-spacing:-.03em} h1{line-height:1.15}'
        'dl{display:grid;grid-template-columns:minmax(8rem,1fr) 3fr;background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:1rem;gap:.5rem}'
        'dt{font-weight:700} dd{margin:0;overflow-wrap:anywhere}'
        '.table{overflow:auto;border:1px solid #cbd5e1;border-radius:10px;background:#fff}'
        'table{border:0;border-collapse:collapse;width:100%} thead{background:#e9eff6}'
        'td,th{border:0;border-bottom:1px solid #cbd5e1;padding:.55rem;text-align:left}'
        'pre{white-space:pre-wrap;overflow-wrap:anywhere} details{margin:1.25rem 0}'
        '@media(max-width:480px){dl{grid-template-columns:auto}dd{margin-bottom:.4rem}}</style>'
        '<h1>Network Forensics scan report</h1>'
        f'<p>{escape(summary["limitations"])}</p><dl>{props}</dl><h2>Findings</h2>'
        f'<p>Showing {min(len(scan.findings), 250):,} of {len(scan.findings):,} findings.</p>'
        f'<div class="table" tabindex="0" role="region" aria-label="Findings">{table}</div>'
        f'<details><summary>Technical appendix and provenance</summary><pre>{provenance}</pre></details></html>'
    )
    return {
        "report.html": report.encode(), "summary.json": json_bytes(summary),
        "findings.csv": scan.findings.to_csv(index=False).encode(),
        "classified_flows.csv": scan.flows.to_csv(index=False).encode(),
        "signature_evidence.json": json_bytes({"status": summary["signatures"]["status"], "alerts": scan.alerts,
                                               "provenance": summary["signatures"]}),
        "model_evidence.csv": appendix.to_csv(index=False).encode(),
    }
