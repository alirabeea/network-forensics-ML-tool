"""Primary scan results, investigations, and report downloads."""

from pathlib import Path
import json

import pandas as pd
import streamlit as st

from app import charts, views
from network_forensics.forensics.report import wireshark_filter
from network_forensics.forensics.scan import BOTH, ML_ONLY, SIGNATURE_ONLY, LIMITED, UNFLAGGED, export_scan


def metrics(entries, key="capture_metrics"):
    with st.container(key=key):
        for column, (label, value) in zip(st.columns(len(entries)), entries, strict=True):
            column.metric(label, f"{value:,}" if isinstance(value, int) else value)


def results(scan, open_finding, paper):
    info = scan.summary
    views.heading(info["filename"], "Scan results")
    if scan.findings.empty:
        if info["limited"]:
            st.warning(info["status"], icon=":material/warning:")
        else:
            st.info(info["status"])
    else:
        st.warning(info["status"], icon=":material/radar:")
    if info["limited"]:
        st.caption("Coverage was limited. Affected traffic may need further review.")
    metrics([("Packets read", info["packets"]), ("Flows assessed", info["assessed_flows"]),
             ("Unique flagged flows", info["flagged_flows"]), ("Flagged share", views.pct(info["flagged_fraction"])),
             ("Scan time", f"{info['analysis_seconds']:.1f} s")])
    metrics([("ML flagged", info["ml_flagged_flows"]), ("ML only", info["ml_only"]),
             ("Signature only", info["signature_only"]), ("Both methods", info["both"]),
             ("Unflagged flows", info["unflagged"]), ("Unmatched findings", info["unmatched"])],
            key="finding_metrics")
    st.caption(f"Packets used · {info['supported_packets']:,}/{info['packets']:,}    "
               f"ML flow coverage · {info['ml_assessed_flows']:,}/{info['flows']:,}    "
               f"Flows with insufficient analysis · {info['insufficient']:,}")
    st.subheader("Findings")
    if scan.findings.empty:
        st.caption("Review coverage and flow details before drawing conclusions.")
    else:
        table = scan.findings.loc[:, ["detection", "description", "source", "destination", "protocol",
                                     "timestamp", "ensemble_score", "action", "finding"]]
        page_size = 100
        pages = (len(table) + page_size - 1) // page_size
        if pages > 1:
            page = st.number_input("Findings page", 1, pages, key=f"results_page_{st.session_state['scan_revision']}")
            table = table.iloc[(page - 1) * page_size:page * page_size]
        st.dataframe(table, hide_index=True, width="stretch", height=min(40 + 35 * len(table), 425),
                     column_config={
                         "detection": st.column_config.TextColumn("Detection", width=135),
                         "description": st.column_config.TextColumn("Finding", width=275),
                         "source": "Source", "destination": "Destination", "protocol": "Protocol",
                         "timestamp": "Timestamp (UTC)", "action": "Review action", "finding": "Reference",
                         "ensemble_score": st.column_config.NumberColumn("ML score", format="%.3f"),
                     })
        choice = st.selectbox("Finding to investigate", table["finding"].tolist())
        st.button("Open finding", on_click=open_finding, args=(choice,), icon=":material/search:")
    if len(scan.flows) > 3:
        a, b = st.columns([1.55, 1])
        with a:
            st.subheader("Network activity")
            frame = scan.flows.assign(prediction=scan.flows["finding_source"].isin([ML_ONLY, SIGNATURE_ONLY, BOTH]).astype(int))
            figure = charts.activity(frame)
            if figure is not None:
                views.plot(figure, "overview_activity")
        with b:
            st.subheader("Detection sources")
            views.plot(charts.donut([ML_ONLY, SIGNATURE_ONLY, BOTH, UNFLAGGED, LIMITED],
                                    [info["ml_only"], info["signature_only"], info["both"], info["unflagged"],
                                     info["insufficient"]], ["#f6b675", "#bb91ee", "#fa8686", "#83a4ba", "#475c76"]),
                       "overview_source")
        flagged = scan.flows.loc[scan.flows["finding_source"].isin([ML_ONLY, SIGNATURE_ONLY, BOTH])]
        if not flagged.empty:
            st.subheader("Most flagged destinations")
            short = flagged["destination_ip"].value_counts().head(8)
            st.bar_chart(short.rename_axis("Destination").rename("Flagged flows"), color="#f6b675")
    technical(scan, paper)


def technical(scan, paper):
    with st.expander("Technical Details", key="technical_details", on_change="rerun"):
        if not st.session_state["technical_details"]:
            return
        info = scan.summary
        st.markdown("**Engine coverage and provenance**")
        st.json({key: info[key] for key in ("ensemble", "issues", "signatures", "auxiliary", "threshold",
                                           "skipped_packets", "stages") if key in info}, expanded=False)
        if scan.alerts:
            st.markdown("**Signature alerts**")
            subset = scan.alerts[:500]
            st.dataframe(subset, hide_index=True)
            st.caption(f"{len(subset):,} of {len(scan.alerts):,} alerts displayed. Reports contain the full list.")
        if scan.batch.models:
            rows = []
            for name, result in scan.batch.models.items():
                rows.append({"Model": views.model_label(name), "Flags": result.summary["suspicious"],
                             "Threshold": result.summary["threshold"], "SHA-256": result.summary["model_sha256"]})
            st.dataframe(rows, hide_index=True)
            agreement = scan.batch.agreement()
            st.caption(f"{int(agreement['model_disagreement'].sum()):,} flows with individual-model disagreement.")
            keys = list(scan.batch.models)
            if len(keys) > 1:
                decisions = pd.DataFrame({views.model_label(key): scan.batch.models[key].flags for key in keys})
                matrix = pd.DataFrame({name: {other: float(decisions[name].eq(decisions[other]).mean())
                                              for other in decisions.columns} for name in decisions.columns})
                st.caption("Fraction of decisions in agreement")
                st.dataframe(matrix)
            if not scan.flows.empty:
                key = st.selectbox("Model score distribution", keys, format_func=views.model_label)
                tested = scan.batch.models[key]
                frame = pd.DataFrame({"model_score": tested.scores})
                views.plot(charts.scores(frame, tested.summary["threshold"]), "technical_scores")
        if not scan.flows.empty:
            st.bar_chart(scan.flows["protocol"].value_counts(), x_label="Protocol", y_label="Flows")
        evidence = paper / "ENSEMBLE_EVIDENCE.json"
        if evidence.is_file():
            benchmark = json.loads(evidence.read_text())
            st.markdown("**Capture-group validation**")
            metrics_table = [{"Candidate": name.replace("_", " "), "F1": views.pct(row["validation"]["metrics"]["f1"]),
                              "Recall": views.pct(row["validation"]["metrics"]["recall"]),
                              "FPR": views.pct(row["validation"]["metrics"]["fpr"])}
                             for name, row in benchmark["candidates"].items() if row["eligible"]]
            st.dataframe(metrics_table, hide_index=True)
            independent = benchmark.get("independent", {})
            chosen = independent.get("ensembles", {}).get(benchmark["selected"])
            if chosen:
                st.caption(f"Untouched capture replay · {independent['rows']:,} matched flows")
                st.json(chosen["metrics"], expanded=False)
                if chosen["pr_curve"]:
                    st.line_chart(pd.DataFrame(chosen["pr_curve"]), x="recall", y="precision", x_label="Recall",
                                  y_label="Precision")
        history = paper / "EXPERIMENT_EVIDENCE.json"
        profiles = paper / "OPERATING_POINTS.json"
        if history.is_file() and profiles.is_file() and st.checkbox("Show historical model benchmarks"):
            followup = json.loads((paper / "CAPTURE_FOLLOWUP.json").read_text())
            views.performance(json.loads(profiles.read_text()), json.loads(history.read_text()), followup)
            raw_ml = paper / "RAW_ML_EVIDENCE.json"
            if raw_ml.is_file():
                augmentation = json.loads((paper / "RAW_ML_AUGMENTATION.json").read_text())
                views.raw_ml_performance(json.loads(raw_ml.read_text()), augmentation)


def investigate(scan, preferred, revision):
    views.heading("Investigate", "Trace a finding to a connection or packet.", scan.summary["filename"])
    mode = st.radio("Show", ["Findings", "All flows"], horizontal=True,
                    index=0 if not scan.findings.empty else 1, key=f"investigation_mode_{revision}")
    identifiers = (scan.findings["finding"] if mode == "Findings" else scan.flows["flow_id"]).tolist()
    if not identifiers:
        st.info("There are no records in this view.")
        return
    search = st.text_input("Filter by flow or frame ID", key=f"find_filter_{revision}").strip().lower()
    if search:
        identifiers = [value for value in identifiers if search in value.lower()]
    if not identifiers:
        st.info("No matching records.")
        return
    page_size = 250
    current = identifiers.index(preferred) // page_size + 1 if preferred in identifiers else 1
    pages = (len(identifiers) + page_size - 1) // page_size
    page = st.number_input("Page", 1, pages, current, key=f"finding_page_{revision}_{mode}_{search}") if pages > 1 else 1
    choices = identifiers[(page - 1) * page_size:page * page_size]
    identity = st.selectbox("Select a finding or flow", choices, index=choices.index(preferred) if preferred in choices else 0,
                            key=f"finding_id_{revision}_{mode}_{page}_{search}_{preferred}")
    flow = scan.flows.loc[scan.flows["flow_id"].eq(identity)]
    if flow.empty:
        row = scan.findings.loc[scan.findings["finding"].eq(identity)].iloc[0]
        st.subheader(row["description"])
        st.text(f"{row['source']} → {row['destination']} · {row['protocol']} · {row['timestamp']}")
        if row["wireshark_filter"]:
            st.code(row["wireshark_filter"], language=None)
        st.caption("This packet finding could not be linked to a unique flow.")
        if identity.startswith("frame-"):
            matched = [item for item in scan.alerts if str(item.get("pcap_cnt")) == identity[6:]]
        else:
            matched = scan.alerts[:0]  # Alerts without a capture frame retain a table reference.
            position = int(identity.split("-")[1]) - 1
            if position < len(scan.alerts):
                matched = [scan.alerts[position]]
        if matched:
            with st.expander("Signature rule details"):
                st.dataframe(matched, hide_index=True)
        return
    row = flow.iloc[0]
    metrics([("Finding source", row["finding_source"]), ("Protocol", row["protocol"]),
             ("Capture frame range", f"{row['first_packet']}–{row['last_packet']}")])
    st.subheader("Connection")
    st.text(f"{row['source_ip']}:{row['source_port']} → {row['destination_ip']}:{row['destination_port']}")
    st.caption(f"{row['start_time']} · {row['transport_payload_bytes']:,} transport bytes")
    st.code(wireshark_filter(row), language=None, wrap_lines=True)
    if row["signature_evidence"]:
        st.warning(row["signature_evidence"])
    with st.expander("Supporting evidence"):
        if pd.notna(row["ensemble_score"]):
            st.metric("Ensemble score", f"{row['ensemble_score']:.5f}")
        individual = [{"Model": views.model_label(key), "Score": model.scores[row.name],
                       "Flagged": bool(model.flags[row.name])} for key, model in scan.batch.models.items()]
        if individual:
            st.dataframe(individual, hide_index=True)
            votes = sum(entry["Flagged"] for entry in individual)
            st.caption(f"{votes} of {len(individual)} flow models flagged this connection.")
        for name, label in (("packet_ml_score", "Single-packet score"), ("anomaly_rank", "Benign-reference anomaly rank")):
            if name in row and pd.notna(row[name]):
                st.caption(f"{label} · {row[name]:.5f}")
        if "packet_ml_score" in row and pd.notna(row["packet_ml_score"]):
            st.code(f"frame.number == {row['first_packet']}", language=None)
        matched = [alert for alert in scan.alerts if alert["extracted_flow_id"] == identity]
        if matched:
            st.dataframe(matched, hide_index=True)
        features = sorted({feature for model in scan.batch.models.values() for feature in model.summary["features"]})
        if features:
            st.dataframe({"Feature": features, "Observed": [row[key] for key in features]}, hide_index=True)


@st.cache_data(show_spinner=False, max_entries=2)
def report_files(scan):
    return export_scan(scan)


def reports(scan):
    views.heading("Reports", "Download a record of this scan.", scan.summary["filename"])
    types = {".csv": "text/csv", ".html": "text/html", ".json": "application/json"}
    labels = {"report.html": "Scan report", "summary.json": "Scan summary", "findings.csv": "Consolidated findings",
              "classified_flows.csv": "All flows"}
    files = report_files(scan)
    for name, label in labels.items():
        st.download_button(label, files[name], name, types[Path(name).suffix], on_click="ignore",
                           icon=":material/download:", width="stretch")
    with st.expander("Technical exports"):
        for name, label in (("signature_evidence.json", "Signature evidence"), ("model_evidence.csv", "Model evidence")):
            st.download_button(label, files[name], name, types[Path(name).suffix], on_click="ignore",
                               icon=":material/download:", width="stretch")
