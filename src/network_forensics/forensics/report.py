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
        f"frame.time_epoch >= {epoch(row['start_us'])} && frame.time_epoch <= {epoch(row['end_us'])}"
    )


def report_html(analysis):
    summary = analysis.summary
    flagged = analysis.flows.loc[analysis.flows["prediction"] == 1].nlargest(100, "model_score")
    properties = (
        ("Capture", summary["filename"]), ("SHA-256", summary["capture_sha256"]),
        ("Format", summary["format"]), ("First packet (UTC)", summary["capture_start"]),
        ("Last packet (UTC)", summary["capture_end"]), ("Packets read", summary["packets"]),
        ("Unsupported / malformed / truncated", f"{summary['unsupported_packets']} / {summary['malformed_packets']} / {summary['truncated_packets']}"),
        ("Flows / benign / suspicious", f"{summary['flows']} / {summary['benign']} / {summary['suspicious']}"),
        ("Flagged", f"{summary['flagged_fraction']:.2%}"),
        ("Model", f"{summary['protocol']} / {summary['model']}"),
        ("Model SHA-256", summary["model_sha256"]), ("Threshold", f"{summary['threshold']:.6g}"),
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
{evidence}</html>"""


def export_payloads(analysis):
    suspicious = analysis.flows.loc[analysis.flows["prediction"] == 1]
    return {
        "classified_flows.csv": analysis.flows.to_csv(index=False).encode(),
        "suspicious_flows.csv": suspicious.to_csv(index=False).encode(),
        "summary.json": (json.dumps(analysis.summary, indent=2, allow_nan=False) + "\n").encode(),
        "report.html": report_html(analysis).encode(),
    }


def export(analysis, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    for name, payload in export_payloads(analysis).items():
        (output / name).write_bytes(payload)


def restore_analysis(folder):
    from network_forensics.inference.analysis import Analysis

    folder = Path(folder)
    summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    frame = pd.read_csv(folder / "classified_flows.csv", keep_default_na=True)
    return Analysis(frame, summary)
