"""Generate evidence pointers and portable investigation exports."""

import html
import ipaddress
import json
from pathlib import Path

import pandas as pd


def wireshark_filter(row):
    a = ipaddress.ip_address(row["source_ip"])
    b = ipaddress.ip_address(row["destination_ip"])
    family = "ip" if a.version == 4 else "ipv6"
    protocol = {"TCP": "tcp", "UDP": "udp"}[row["protocol"]]
    a_port, b_port = int(row["source_port"]), int(row["destination_port"])

    def direction(origin, destination, sport, dport):
        return (
            f"({family}.src == {origin} && {family}.dst == {destination} && "
            f"{protocol}.srcport == {sport} && {protocol}.dstport == {dport})"
        )

    def epoch(value):
        seconds, micros = divmod(abs(int(value)), 1_000_000)
        return f"{'-' if value < 0 else ''}{seconds}.{micros:06d}"

    return (
        f"({direction(a, b, a_port, b_port)} || {direction(b, a, b_port, a_port)}) && "
        f"frame.time_epoch >= {epoch(row['start_us'])} && frame.time_epoch < {epoch(row['end_us'] + 1)}"
    )


def _signature_html(analysis):
    from network_forensics.forensics.signatures import checksum_diagnostic, combined_counts

    heading = "<h2>Offline signature evidence</h2>"
    evidence = analysis.signatures
    if evidence is None:
        return heading + "<p>Signature detection was skipped.</p>"
    if evidence["status"] != "complete":
        return heading + "<p>Signature detection was not performed. " + html.escape(evidence["detail"]) + "</p>"
    alerts = evidence["alerts"]
    diagnostic_count = sum(checksum_diagnostic(alert) for alert in alerts)
    counts = combined_counts(analysis.flows, alerts)
    header = (
        f"<p>{len(alerts):,} EVE alerts, including {diagnostic_count:,} capture checksum diagnostics. "
        f"Combined findings: {counts['combined']:,}. Checksum diagnostics are retained for review and excluded "
        "from combined counts.</p>"
        f"<p>{html.escape(evidence['engine'])} · {evidence['rules_loaded']:,} loaded rules. "
        f"Showing {min(len(alerts), 100):,} of {len(alerts):,} alerts. "
        "Full rule, endpoint, packet and timestamp details are available in signature_evidence.json.</p>"
    )
    rows = []
    for alert in alerts[:100]:
        rule = f"{alert['gid']}:{alert['signature_id']}:{alert['rev']} {alert['signature']}"
        disposition = "Capture checksum diagnostic" if checksum_diagnostic(alert) else "Signature match"
        values = (rule, alert["timestamp"], alert["extracted_flow_id"] or "Unmatched",
                  alert["wireshark_filter"] or "", disposition)
        rows.append("<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in values) + "</tr>")
    table = (
        "<table><thead><tr><th>Rule and message</th><th>Timestamp</th><th>Flow</th>"
        "<th>Wireshark filter</th><th>Evidence type</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>" if rows else ""
    )
    return heading + header + table


def _auxiliary_html(summary):
    auxiliary = summary.get("auxiliary", {})
    if not auxiliary:
        return ""
    descriptions = {"packet_ml_score": "Single-packet classifier", "anomaly_rank": "Anomaly rank"}
    rows = "".join(
        f"<li>{descriptions[name]} assessed {entry['scored']:,} records, with "
        f"{entry['flagged_for_review']:,} above its recorded threshold.</li>"
        for name, entry in auxiliary.items()
    )
    return ("<h2>Additional ML evidence</h2>"
            f"<ul>{rows}</ul><p>Record-level scores are in the flow CSV. Anomaly ranks measure rarity.</p>")


def report_html(analysis):
    summary = analysis.summary
    flagged = analysis.flows.loc[analysis.flows["prediction"] == 1].nlargest(100, "model_score")
    properties = (
        ("Capture", summary["filename"]), ("SHA-256", summary["capture_sha256"]),
        ("Format", summary["format"]), ("First packet (UTC)", summary["capture_start"]),
        ("Last packet (UTC)", summary["capture_end"]), ("Packets read", summary["packets"]),
        ("Unsupported / malformed / truncated", f"{summary['unsupported_packets']} / {summary['malformed_packets']} / {summary['truncated_packets']}"),
        ("Flows / not ML flagged / ML flagged", f"{summary['flows']} / {summary['benign']} / {summary['suspicious']}"),
        ("Flagged", f"{summary['flagged_fraction']:.2%}"),
        ("Model", f"{summary['protocol']} / {summary['model']}"),
        ("Model SHA-256", summary["model_sha256"]), ("Threshold", f"{summary['threshold']:.6g}"),
        ("Operating point", summary.get("threshold_profile", "Validated default")),
        ("Extractor", f"{summary['extractor']} {summary['extractor_version']}"),
        ("Processing time", f"{summary['analysis_seconds']:.3f} s"),
    )
    meta = "".join(f"<dt>{html.escape(label)}</dt><dd>{html.escape(str(value))}</dd>" for label, value in properties)
    rows = []
    for record in flagged.to_dict("records"):
        endpoint = f"{record['source_ip']}:{record['source_port']} to {record['destination_ip']}:{record['destination_port']}"
        rows.append(
            f"<tr><td>{html.escape(record['flow_id'])}</td><td>{html.escape(endpoint)}</td>"
            f"<td>{html.escape(record['protocol'])}</td><td>{html.escape(record['start_time'])}</td>"
            f"<td>{record['model_score']:.4f}</td><td><code>{html.escape(wireshark_filter(record))}</code></td></tr>"
        )
    evidence = (
        "<p>No flows exceeded the selected threshold.</p>" if not rows else
        "<table><thead><tr><th>Flow</th><th>Endpoints</th><th>Protocol</th><th>Start (UTC)</th>"
        "<th>Score</th><th>Wireshark display filter</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network traffic forensic analysis</title><style>
body{{font:16px system-ui;margin:3em auto;max-width:75rem;padding:0 1em;color:#192638}}
h1,h2{{color:#142b45}} dt{{font-weight:700}} dd{{margin:0 0 .5em;overflow-wrap:anywhere}}
table{{border-collapse:collapse;width:100%}} td,th{{text-align:left;border-bottom:1px solid #cbd5e1;padding:.55em}}
code{{font-size:.8em;overflow-wrap:anywhere}}
</style><h1>Network traffic forensic analysis</h1>
<p>Model flags are hypotheses for investigator review. Scores rank flows and do not establish ground truth.</p>
<dl>{meta}</dl><h2>Highest-scoring flagged flows ({len(flagged)} of {summary['suspicious']})</h2>
<p>Inspect the original capture with the endpoint and time filter. Full results are available as CSV.</p>
{evidence}{_auxiliary_html(summary)}{_signature_html(analysis)}</html>"""


def export_payloads(analysis):
    suspicious = analysis.flows.loc[analysis.flows["prediction"] == 1]
    payloads = {
        "classified_flows.csv": analysis.flows.to_csv(index=False).encode(),
        "suspicious_flows.csv": suspicious.to_csv(index=False).encode(),
        "summary.json": (json.dumps(analysis.summary, indent=2, allow_nan=False) + "\n").encode(),
        "report.html": report_html(analysis).encode(),
    }
    if analysis.signatures is not None:
        from network_forensics.forensics.signatures import combined_counts

        evidence = dict(analysis.signatures)
        if evidence["status"] == "complete":
            evidence["combined_counts"] = combined_counts(analysis.flows, evidence["alerts"])
        payloads["signature_evidence.json"] = (json.dumps(evidence, indent=2, allow_nan=False) + "\n").encode()
    return payloads


def export(analysis, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    payloads = export_payloads(analysis)
    if "signature_evidence.json" not in payloads:
        (output / "signature_evidence.json").unlink(missing_ok=True)
    for name, payload in payloads.items():
        (output / name).write_bytes(payload)


def restore_analysis(folder):
    from network_forensics.inference.analysis import Analysis

    folder = Path(folder)
    summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    frame = pd.read_csv(folder / "classified_flows.csv", keep_default_na=True)
    evidence = folder / "signature_evidence.json"
    signatures = json.loads(evidence.read_text(encoding="utf-8")) if evidence.is_file() else None
    return Analysis(frame, summary, signatures)


def comparison_payloads(batch):
    """Preserve each model's exact decisions on a common flow index."""
    agreement = batch.agreement()
    columns = {}
    for key, model in batch.models.items():
        columns[f"{key} score"] = model.scores
        columns[f"{key} prediction"] = model.flags
        columns[f"{key} classification"] = pd.Series(model.flags, index=batch.flows.index).map(
            {0: "Benign", 1: "Suspicious"}
        )
    table = batch.flows.join(pd.DataFrame(columns, index=batch.flows.index)).join(agreement)
    summary = {
        "models": {key: model.summary for key, model in batch.models.items()},
        "elapsed_seconds": batch.elapsed_seconds,
        "flagged_by_any": int(agreement["flagged_by_any"].sum()),
        "flagged_by_all": int(agreement["flagged_by_all"].sum()),
        "model_disagreement": int(agreement["model_disagreement"].sum()),
        "scope": "Unlabeled capture. Agreement describes predictions, not measured accuracy.",
    }
    return {
        "model_comparison.csv": table.to_csv(index=False).encode(),
        "comparison_summary.json": (json.dumps(summary, indent=2, allow_nan=False) + "\n").encode(),
    }
