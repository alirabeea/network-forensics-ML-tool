"""Primary scan results, investigations, and report downloads."""

from pathlib import Path

import pandas as pd
import streamlit as st

from app import charts, views
from network_forensics.forensics.report import wireshark_filter
from network_forensics.forensics.scan import BOTH, ML_ONLY, SIGNATURE_ONLY, LIMITED, UNFLAGGED, decision_threshold, export_scan
from network_forensics.inference.ensemble import calibrate_score, policy_components


def metrics(entries, key="capture_metrics"):
    with st.container(key=key):
        for column, (label, value) in zip(st.columns(len(entries)), entries, strict=True):
            column.metric(label, f"{value:,}" if isinstance(value, int) else value)


SIGNATURE_NOTES = {
    "complete": "Suricata signature check completed.",
    "disabled": "Suricata was disabled. Signature detection was not performed.",
    "unavailable": "Suricata was unavailable. Signature detection was not performed.",
    "failed": "Suricata failed during execution. Results contain the available ML evidence.",
}
FINDING_COLUMNS = {
    "description": "Finding", "source": "Source endpoint", "destination": "Destination endpoint",
    "protocol": "Protocol", "timestamp": "Timestamp (UTC)", "detection": "Detection",
    "ensemble_score": st.column_config.NumberColumn("ML score", format="%.3f"),
    "finding": "Reference",
}


def finding_filters(table, key):
    with st.container(border=True, key=f"{key}_filters"):
        search, methods, order = st.columns([1.3, 1, 1])
        query = search.text_input("Search findings", placeholder="Endpoint, protocol, rule, or reference",
                                  key=f"{key}_search").strip()
        detections = methods.multiselect("Detection methods", sorted(table["detection"].unique()),
                                         key=f"{key}_methods", placeholder="All methods")
        sort = order.selectbox("Sort findings", ["Capture order", "Highest ML score", "Detection method"],
                               key=f"{key}_sort")
    if query:
        matches = pd.Series(False, index=table.index)
        for field in ("finding", "description", "source", "destination", "protocol"):
            matches |= table[field].astype(str).str.contains(query, case=False, regex=False, na=False)
        table = table.loc[matches]
    if detections:
        table = table.loc[table["detection"].isin(detections)]
    if sort != "Capture order":
        table = table.sort_values("ensemble_score" if sort == "Highest ML score" else "detection",
                                  ascending=sort != "Highest ML score", kind="stable")
    return table


def results(scan, open_finding):
    info = scan.summary
    signature_status = info["signatures"]["status"]
    views.heading(info["filename"], f"{info['scan_mode']} scan · {info['analysis_seconds']:.2f} s",
                  "Scan results")
    if policy := info["ensemble"]:
        version = policy.get("version", "release schema 1")
        st.caption(f"ML policy · {policy['name'].replace('_', ' ')} · {version}")
    with st.container(border=True):
        if signature_status == "failed":
            st.error("Signature detection failed", icon=":material/error:")
        if info["limited"] or not scan.findings.empty:
            st.warning(info["status"], icon=":material/warning:")
        else:
            st.info(info["status"], icon=":material/info:")
        st.caption(SIGNATURE_NOTES[signature_status])
        st.caption(f"Packet coverage {info['supported_packets']:,} of {info['packets']:,} · "
                   f"ML flow coverage {info['ml_assessed_flows']:,} of {info['flows']:,} · "
                   f"{info['insufficient']:,} insufficiently analyzed")
        if signature_status in {"unavailable", "failed"}:
            with st.expander("Signature engine details"):
                st.text(info["signatures"].get("detail", "Check the local Suricata configuration and rescan."))
    metrics([("Packets analyzed", info["supported_packets"]), ("Flows analyzed", info["assessed_flows"]),
             ("Unique flagged flows", info["flagged_flows"]), ("Unflagged flows", info["unflagged"]),
             ("Flagged share", views.pct(info["flagged_fraction"])), ("ML flagged", info["ml_flagged_flows"])])
    if signature_status == "complete":
        metrics([("Signature only", info["signature_only"]), ("Both methods", info["both"]),
                 ("Unmatched findings", info["unmatched"])], key="finding_metrics")
    comparison = st.session_state.get("scan_comparison")
    if comparison:
        with st.expander("Compare with the previous scan of this capture"):
            current = {"Mode": info["scan_mode"], "ML flags": info["ml_flagged_flows"],
                       "Unique flagged flows": info["flagged_flows"],
                       "Unmatched findings": info["unmatched"] if signature_status == "complete" else None}
            st.dataframe([current, comparison], hide_index=True)
    if "decision_evidence" in info:
        suppressed = scan.flows.loc[scan.flows["ensemble_suppressed"], "flow_id"]
        if not suppressed.empty:
            st.warning(f"Individual classifiers flagged {len(suppressed):,} flows that the ensemble left unflagged.")
            st.button("Inspect model disagreement", on_click=open_finding, args=(suppressed.iloc[0], True),
                      icon=":material/manage_search:")
    st.subheader("Findings")
    if scan.findings.empty:
        st.caption("No supported network flows were reconstructed." if scan.flows.empty else
                   "No findings to investigate. Review coverage before drawing conclusions.")
    else:
        key = f"results_{st.session_state['scan_revision']}"
        with st.expander("Search, filter and sort findings", expanded=len(scan.findings) > 1):
            table = finding_filters(scan.findings, key)
        if table.empty:
            st.info("No matching findings. Clear the search or detection filters.")
        else:
            page_size = 100
            pages = (len(table) + page_size - 1) // page_size
            st.caption(f"{len(table):,} matching findings")
            if pages > 1:
                page = st.number_input("Findings page", 1, pages, key=f"{key}_page")
                table = table.iloc[(page - 1) * page_size:page * page_size]
            st.dataframe(table[list(FINDING_COLUMNS)], hide_index=True, width="stretch",
                         height=min(40 + 35 * len(table), 425), column_config=FINDING_COLUMNS)
            choice = table.iloc[0]["finding"] if len(table) == 1 else st.selectbox(
                "Finding to investigate", table["finding"].tolist(), key=f"{key}_finding")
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
            sources = [(ML_ONLY, info["ml_only"], "#f4bf81"), (UNFLAGGED, info["unflagged"], "#83a4ba"),
                       (LIMITED, info["insufficient"], "#687c97")]
            if signature_status == "complete":
                sources[1:1] = [(SIGNATURE_ONLY, info["signature_only"], "#bb91ee"), (BOTH, info["both"], "#f4959f")]
            labels, counts, colors = zip(*(item for item in sources if item[1]))
            views.plot(charts.donut(labels, counts, colors), "overview_source")
        flagged = scan.flows.loc[scan.flows["finding_source"].isin([ML_ONLY, SIGNATURE_ONLY, BOTH])]
        if not flagged.empty:
            st.subheader("Most flagged destinations")
            views.plot(charts.ranks(flagged, "destination_ip"), "flagged_destinations")
    technical(scan)


def technical(scan):
    with st.expander("Technical Details", key="technical_details", on_change="rerun"):
        if not st.session_state["technical_details"]:
            return
        info = scan.summary
        st.markdown("**Engine coverage and provenance**")
        policy = info["ensemble"]
        context = {key: info[key] for key in ("issues", "signatures", "auxiliary", "threshold",
                                              "decision_evidence", "skipped_packets", "stages") if key in info}
        if policy:
            context["ensemble"] = {key: value for key, value in policy.items()
                                   if key not in {"validation", "profiles"}}
        st.json(context, expanded=False)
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


def investigate(scan, preferred, revision):
    views.heading("Investigate", "Trace a finding to a connection or packet.", scan.summary["filename"])
    mode = st.radio("Evidence view", ["Findings", "All flows"], horizontal=True,
                    index=0 if not scan.findings.empty else 1, key=f"investigation_mode_{revision}")
    if mode == "Findings":
        with st.expander("Search, filter and sort findings", expanded=len(scan.findings) > 1):
            filtered = finding_filters(scan.findings, f"investigate_{revision}")
        identifiers = filtered["finding"].tolist()
    else:
        filtered = scan.flows
        if "ensemble_suppressed" in filtered and st.checkbox(
            "Only flows where a component flagged and the ensemble did not", key=f"filter_disagreement_{revision}"
        ):
            filtered = filtered.loc[filtered["ensemble_suppressed"]]
        query = st.text_input("Search flows", placeholder="Flow reference, endpoint, or protocol",
                              key=f"flow_search_{revision}").strip()
        if query:
            matches = pd.Series(False, index=filtered.index)
            for field in ("flow_id", "source_ip", "destination_ip", "protocol"):
                matches |= filtered[field].astype(str).str.contains(query, case=False, regex=False, na=False)
            filtered = filtered.loc[matches]
        identifiers = filtered["flow_id"].tolist()
    if not identifiers:
        st.info("No records match this view. Clear the filters, or select All flows to review captured connections.")
        return
    page_size = 250
    current = identifiers.index(preferred) // page_size + 1 if preferred in identifiers else 1
    pages = (len(identifiers) + page_size - 1) // page_size
    page = st.number_input("Page", 1, pages, current, key=f"finding_page_{revision}_{mode}_{preferred}") if pages > 1 else 1
    choices = identifiers[(page - 1) * page_size:page * page_size]
    identity = choices[0] if len(choices) == 1 else st.selectbox(
        "Select a finding or flow", choices, index=choices.index(preferred) if preferred in choices else 0,
        key=f"finding_id_{revision}_{mode}_{page}_{preferred}")
    if mode == "Findings":
        selected = filtered.loc[filtered["finding"].eq(identity)]
        st.download_button("Export selected finding", selected.to_csv(index=False), "finding.csv",
                           "text/csv", on_click="ignore", icon=":material/download:")
    flow = scan.flows.loc[scan.flows["flow_id"].eq(identity)]
    if flow.empty:
        row = scan.findings.loc[scan.findings["finding"].eq(identity)].iloc[0]
        st.subheader(row["description"])
        st.caption(f"{row['protocol']} · {row['timestamp']}")
        st.code(f"{row['source']} → {row['destination']}", language=None, wrap_lines=True)
        if row["wireshark_filter"]:
            st.caption("Wireshark display filter")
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
    def endpoint(ip, port):
        return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"

    left, right = st.columns(2)
    for column, direction in ((left, "source"), (right, "destination")):
        column.caption(f"{direction.title()} endpoint")
        column.code(endpoint(row[f"{direction}_ip"], row[f"{direction}_port"]), language=None)
    st.caption(f"{row['start_time']} · {row['transport_payload_bytes']:,} transport bytes · "
               f"{row['total_fwd_packets']:,} forward packets · {row['total_backward_packets']:,} reverse packets")
    st.caption("Wireshark display filter")
    st.code(wireshark_filter(row), language=None, wrap_lines=True)
    if row["signature_evidence"]:
        st.warning(row["signature_evidence"])
    with st.expander("Model predictions and signature evidence", expanded=True):
        if pd.notna(row["ml_flagged"]):
            st.caption("Ensemble decision · Flagged" if row["ml_flagged"] else "Ensemble decision · Unflagged")
        else:
            st.caption("Ensemble decision unavailable for this flow.")
        if pd.notna(row["ensemble_score"]):
            st.metric("Ensemble score", f"{row['ensemble_score']:.5f}")
        if policy := scan.summary["ensemble"]:
            if selected := next((item for item in policy["branches"] if item["scope"] == row.get("ensemble_route")), None):
                st.caption(f"Route · {selected['scope']} · {selected['method'].title()} · "
                           f"Ensemble cutoff {policy['threshold']:.6g}")
                if selected["method"] == "vote":
                    st.caption("The score is the sum of positive vote weights.")
                st.dataframe(component_evidence(scan, policy, selected, row), hide_index=True)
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


def component_evidence(scan, policy, branch, row):
    evidence = []
    for index, key in enumerate(branch["inputs"]):
        bundle = policy_components(policy)[key]
        model = scan.batch.models.get(key) or scan.batch.models.get(bundle)
        auxiliary = scan.batch.auxiliary_scores.get(key, scan.batch.auxiliary_scores.get(bundle))
        score = model.scores[row.name] if model else auxiliary[row.name] if auxiliary is not None else None
        cutoff = decision_threshold(policy, branch, index)
        if cutoff is None and model:
            cutoff = model.summary["threshold"]
        entry = {"Decision component": bundle, "Score": score, "Cutoff": cutoff,
                 "Flag": bool(score >= cutoff) if pd.notna(score) and cutoff is not None else None,
                 "Available": bool(pd.notna(score))}
        if "weights" in branch:
            entry["Weight"] = branch["weights"][index]
        if branch["method"] == "soft" and pd.notna(score):
            entry["Calibrated score"] = float(calibrate_score(score, branch["calibrators"][index]))
        evidence.append(entry)
    return evidence


@st.cache_data(show_spinner=False, max_entries=2)
def report_files(scan):
    return export_scan(scan)


def reports(scan, paper, navigate):
    views.heading("Reports", "Download forensic evidence and saved research artifacts.")
    group = st.radio("Report collection", ["Capture reports", "Evaluation reports", "Optimization results", "Research figures"],
                     horizontal=True, key="report_collection")
    if group == "Capture reports":
        if scan is None:
            st.info("Scan a capture to generate a forensic report.")
            st.button("Go to Scan", on_click=navigate, args=("Scan",))
            return
        info = scan.summary
        st.subheader(info["filename"])
        st.caption(f"{info['scan_mode']} scan · {info['status']}")
        st.caption(SIGNATURE_NOTES[info["signatures"]["status"]])
        with st.spinner("Preparing forensic exports"):
            files = report_files(scan)
        entries = [
            ("report.html", "Forensic report", "Scan outcome, coverage, findings and provenance."),
            ("summary.json", "Scan summary", "Counts, engine status and machine-readable provenance."),
            ("findings.csv", "Consolidated findings", "Flagged flows and any unmatched signature evidence."),
            ("classified_flows.csv", "All flows", "Extracted flow records with scan decisions."),
            ("model_evidence.csv", "Model evidence", "Per-model scores and decisions."),
        ]
        if info["signatures"]["status"] == "complete":
            entries.append(("signature_evidence.json", "Signature evidence", "Suricata alerts and rule provenance."))
    else:
        entries = {
            "Evaluation reports": [
                ("CS565-Research-Paper.pdf", "Research paper", "Evaluation methodology and experimental results."),
                ("FINAL_EVALUATION.json", "Evaluation results", "Recorded cohort metrics, curves and confusion matrices."),
                ("GENERALIZATION_CORRECTION.json", "Generalization correction", "Revised diagnostic replay and validation evidence."),
                ("ADAPTIVE_ENSEMBLE.json", "Adaptive evaluation", "Reserved capture outcomes, complementarity and artifact inventory."),
            ],
            "Optimization results": [
                ("FINAL_TRIALS.json", "Optimization trials", "Historical trial configurations, objectives and folds."),
                ("FINAL_DIAGNOSTICS.json", "Optimization diagnostics", "Recorded evidence for the optimization study."),
                ("ADAPTIVE_TRIALS.json", "Adaptive trials", "Grouped ensemble configurations and validation evidence."),
                ("ADAPTIVE_LEARNING.json", "Threshold recalibration", "Frozen and size-specific threshold measurements."),
            ],
            "Research figures": [(str(path.relative_to(paper)), path.stem.replace("_", " ").capitalize(),
                                  "Published research figure.") for path in sorted((paper / "figures").rglob("*.png"))],
        }[group]
        files = {name: paper / name for name, _, _ in entries if (paper / name).is_file()}
    if not files:
        st.info("No artifacts are available in this collection. Restore the published research files from the repository.")
        return
    types = {".csv": "text/csv", ".html": "text/html", ".json": "application/json",
             ".pdf": "application/pdf", ".png": "image/png"}
    for name, label, description in entries:
        content = files.get(name)
        with st.container(border=True, key=f"export_row_{name}"):
            info_col, button_col = st.columns([2.5, 1], vertical_alignment="center")
            info_col.markdown(f"**{label}**")
            suffix = Path(name).suffix
            info_col.caption(f"{description} {suffix.lstrip('.').upper()} · {'Ready' if content else 'Unavailable'}")
            if content:
                button_col.download_button(f"Download {label.lower()}",
                                           content.read_bytes() if isinstance(content, Path) else content,
                                           Path(name).name, types[suffix], on_click="ignore",
                                           icon=":material/download:", key=f"report_{name}", width="stretch")
