"""Investigation, comparison, and benchmark views for the Streamlit dashboard."""

from html import escape
from math import ceil
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app import charts
from network_forensics.extraction.schema import FEATURES
from network_forensics.forensics.signatures import checksum_diagnostic, combined_counts
from network_forensics.forensics.report import comparison_payloads, export_payloads, wireshark_filter


LABELS = {
    "logistic_regression": "Logistic Regression",
    "random_forest": "Random Forest",
    "hist_gradient_boosting": "Histogram Gradient Boosting",
    "isolation_forest": "Isolation Forest",
}
PREDICTION_FILTERS = (
    "All flows", "ML flagged in selected model", "Not ML flagged in selected model",
    "Flagged by any model", "Flagged by all models", "Model disagreement",
)
TABLE = {
    "flow_id": "Flow ID", "classification": "Prediction", "model_score": "Score",
    "source_ip": "Source IP", "source_port": "Source port", "destination_ip": "Destination IP",
    "destination_port": "Destination port", "protocol": "Protocol", "start_time": "Start (UTC)",
    "flow_duration": "Duration (µs)", "total_fwd_packets": "Forward packets",
    "total_backward_packets": "Backward packets", "transport_payload_bytes": "Payload bytes",
}


def model_label(key):
    protocol, model = key.split("/", 1)
    if protocol == "raw-pcap":
        protocol = "IoT-23 research"
    elif protocol == "mixed-pcap":
        protocol = "IoT-23 + CIC research"
    return f"{LABELS.get(model, model)} · {protocol}"


def heading(title, description, category=""):
    label = f'<div class="eyebrow">{escape(category)}</div>' if category else ""
    st.html(f'<div class="page-head">{label}<h1>{escape(title)}</h1><p>{escape(description)}</p></div>')


def plot(figure, key):
    st.plotly_chart(figure, theme=None, width="stretch", key=key, config={"displayModeBar": False})


def selected_model(batch, run_id):
    keys = list(batch.models)
    if len(keys) == 1:
        return keys[0]
    saved, widget = f"view_model_{run_id}", f"result_model_{run_id}"

    def remember():
        st.session_state[saved] = st.session_state[widget]

    return st.pills(
        "Result model", keys, default=st.session_state.get(saved) or keys[0],
        format_func=model_label, key=widget, on_change=remember,
    ) or keys[0]


def pct(value, digits=2):
    return "—" if value is None else f"{value:.{digits}%}"


def _metrics(summary, total):
    skip = sum(summary[k] for k in ("unsupported_packets", "malformed_packets", "truncated_packets"))
    values = [
        ("Packets read", f"{summary['packets']:,}"), ("Flows analyzed", f"{summary['flows']:,}"),
        ("Not ML flagged", f"{summary['benign']:,}"), ("ML flagged", f"{summary['suspicious']:,}"),
        ("Flagged", pct(summary["flagged_fraction"])), ("Skipped packets", f"{skip:,}"),
        ("Processing time", f"{total:.2f} s"),
    ]
    with st.container(key="capture_metrics"):
        for col, (label, value) in zip(st.columns(len(values)), values):
            col.metric(label, value)


def _chart_panel(column, title, figure, key, empty="No flagged flows for this model."):
    with column.container(border=True):
        st.markdown(f"**{title}**")
        if figure is None:
            st.caption(empty)
        else:
            plot(figure, key)


def comparison(batch):
    if len(batch.models) < 2:
        return
    flags = batch.agreement()
    st.subheader("Model comparison")
    columns = st.columns(4)
    values = (
        ("Flagged by any", flags["flagged_by_any"].sum()),
        ("Flagged by all", flags["flagged_by_all"].sum()),
        ("Disagreement", flags["model_disagreement"].sum()),
        ("Agreement", (~flags["model_disagreement"]).sum()),
    )
    for col, (label, number) in zip(columns, values):
        col.metric(label, f"{number:,}")
    rows = []
    for key, result in batch.models.items():
        m = result.summary
        rows.append({
            "Model": model_label(key), "Operating point": m["threshold_profile"], "Threshold": m["threshold"],
            "Not ML flagged": m["benign"], "ML flagged": m["suspicious"],
            "Load (ms)": round(1000 * m["model_load_seconds"], 2), "Inference (ms)": round(1000 * m["inference_seconds"], 2),
        })
    st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("All models scored the same extracted flows. Agreement measures consistency between predictions.")


def capture_page(batch, run_id):
    heading("Capture analysis", "Review coverage, activity, and model flags for this capture.", "Capture workspace")
    key = selected_model(batch, run_id)
    result = batch.for_model(key)
    summary, flows = result.summary, result.flows
    with st.container(border=True):
        st.subheader(summary["filename"])
        st.caption(f"{summary['format']} · {summary['size_bytes']:,} bytes · {model_label(key)} · Threshold {summary['threshold']:.6f}")
        st.caption(f"{summary['capture_start']} to {summary['capture_end']} UTC")
        st.caption("Parsed packets · " + " · ".join(f"{name} {count:,}" for name, count in summary["packet_protocols"].items()))
    _metrics(summary, batch.elapsed_seconds)
    if summary["unsupported_packets"] or summary["truncated_packets"] or summary["malformed_packets"]:
        with st.expander("Skipped and incomplete packets"):
            st.write(
                f"{summary['unsupported_packets']:,} unsupported, {summary['malformed_packets']:,} malformed, "
                f"{summary['truncated_packets']:,} snaplen-truncated."
            )
            if summary["unsupported_reasons"]:
                st.dataframe(
                    [{"Reason": reason, "Packets": number} for reason, number in summary["unsupported_reasons"].items()],
                    hide_index=True, width="stretch",
                )
    st.caption("ML scores are uncalibrated. Review flags and unflagged traffic in capture context.")
    short = (flows["total_fwd_packets"] + flows["total_backward_packets"]).eq(1)
    if short.any():
        st.info(f"{short.sum():,} single-packet flows have insufficient evidence for timing analysis.")
    detection_panels(result, key)
    if flows.empty:
        st.info("No supported TCP or UDP flows were available for ML analysis.")
        return
    timeline, donut = st.columns([2.15, 1])
    _chart_panel(timeline, "Network activity and flagged flows", charts.activity(flows), "activity", "No displayable UTC flow timestamps.")
    _chart_panel(donut, "Prediction distribution", charts.donut(["Not ML flagged", "ML flagged"], [summary["benign"], summary["suspicious"]]), "prediction_distribution")
    left, right = st.columns(2)
    protocols = flows["protocol"].value_counts()
    _chart_panel(left, "Flow protocols", charts.donut(protocols.index.tolist(), protocols.tolist(), ["#9AAEFF", "#6CDEC8"]), "protocols")
    _chart_panel(right, "Model score distribution", charts.scores(flows, summary["threshold"]), "scores")
    st.subheader("Flagged destinations and sources")
    flagged = flows.loc[flows["prediction"].eq(1)]
    for col, label, column in zip(st.columns(3), ("Top source IPs", "Top destination IPs", "Top destination ports"),
                                 ("source_ip", "destination_ip", "destination_port")):
        _chart_panel(col, label, charts.ranks(flagged, column) if len(flagged) else None, column)
    comparison(batch)
    with st.expander("Capture and model provenance"):
        st.json(summary, expanded=False)


def detection_panels(result, key):
    signatures = result.signatures
    ml_tab, signature_tab, combined_tab = st.tabs(["ML detections", "Signature detections", "Combined findings"])
    with ml_tab:
        flags = result.flows.loc[result.flows["prediction"].eq(1)]
        st.caption(f"{len(flags):,} flows flagged by {model_label(key)}")
        if not flags.empty:
            display = flags[list(TABLE)].rename(columns=TABLE).drop(columns="Prediction")
            display["Wireshark filter"] = flags.apply(wireshark_filter, axis=1)
            st.dataframe(display, hide_index=True)
        auxiliary_panels(result)
    if signatures is None or signatures["status"] != "complete":
        message = signatures["detail"] if signatures else "Signature detection was turned off for this analysis."
        st.warning(f"Signature detection was not performed. {message}")
        signature_tab.warning(message)
        combined_tab.caption("Combined findings require a completed signature scan.")
        return
    alerts = signatures["alerts"]
    detections = [alert for alert in alerts if not checksum_diagnostic(alert)]
    diagnostic_count = len(alerts) - len(detections)
    with signature_tab:
        st.caption(f"{len(alerts):,} alerts · {signatures['engine']} · {signatures['rules_loaded']:,} rules")
        if diagnostic_count:
            st.caption(f"{diagnostic_count:,} capture checksum diagnostics. Review capture integrity and possible NIC offloading.")
        if alerts:
            st.dataframe(alerts, hide_index=True)
            index = st.selectbox(
                "Inspect signature alert", range(len(alerts)), index=None,
                key=f"signature_alert_{result.summary['capture_sha256']}",
                format_func=lambda item: f"{item + 1}. {alerts[item]['signature_id']} · {alerts[item]['signature']}",
            )
            if index is not None:
                evidence = alerts[index]
                st.json({name: value for name, value in evidence.items() if name != "wireshark_filter"})
                if evidence["wireshark_filter"]:
                    st.code(evidence["wireshark_filter"], language="text")
        else:
            st.info("Suricata completed the scan and returned no signature alerts.")
        with st.expander("Signature provenance"):
            st.json({name: value for name, value in signatures.items() if name != "alerts"})
    with combined_tab:
        counts = combined_counts(result.flows, alerts)
        if diagnostic_count:
            st.caption("Checksum diagnostics remain in signature evidence and do not contribute to combined findings.")
        for column, label, field in zip(
            st.columns(5), ("ML-only flows", "Signature-only flows", "Flagged by both", "Combined flagged flows", "Unflagged flows"),
            ("ml_only", "signature_only_flows", "both", None, "unflagged_flows"),
        ):
            column.metric(label, counts[field] if field else counts["combined"] - counts["unmatched_findings"])
        st.metric("Findings", counts["combined"], help="Combined flagged flows plus unmatched packet findings.")
        if counts["unmatched_findings"]:
            st.caption(f"{counts['unmatched_findings']:,} unmatched packet findings.")
        linked = {}
        for alert in detections:
            flow_id = alert["extracted_flow_id"]
            if flow_id is not None:
                linked.setdefault(flow_id, []).append(f"{alert['signature_id']} · {alert['signature']}")
        matched = result.flows.loc[result.flows["prediction"].eq(1) | result.flows["flow_id"].isin(linked)]
        if not matched.empty:
            display = matched[list(TABLE)].rename(columns=TABLE).drop(columns="Prediction")
            display["Detection source"] = [
                "Both" if flagged and flow_id in linked else "ML" if flagged else "Signature"
                for flagged, flow_id in zip(matched["prediction"], matched["flow_id"])
            ]
            display["Signature evidence"] = ["; ".join(sorted(set(linked.get(flow_id, ())))) for flow_id in matched["flow_id"]]
            display["Wireshark filter"] = matched.apply(wireshark_filter, axis=1)
            st.dataframe(display, hide_index=True)
        unmatched = [alert for alert in detections if alert["extracted_flow_id"] is None]
        if unmatched:
            st.caption("Signature evidence without a unique extracted flow")
            st.dataframe(unmatched, hide_index=True)


def auxiliary_panels(result):
    for column, details in result.summary.get("auxiliary", {}).items():
        packet = column == "packet_ml_score"
        title = "Single-packet classifier" if packet else "Anomaly ranks"
        st.markdown(f"**{title}**")
        note = ("Packet flags refer to the only packet in each scored flow." if packet else
                "Ranks measure rarity relative to the fitted benign reference.")
        st.caption(f"{details['scored']:,} scored · {details['flagged_for_review']:,} above the review threshold. {note}")
        if details["scored"]:
            selected = result.flows.nlargest(min(50, details["scored"]), column)
            fields = ["flow_id", "source_ip", "destination_ip", "protocol", column]
            if packet:
                fields += ["first_packet", "packet_ml_flag"]
            st.dataframe(selected[fields], hide_index=True)


def raw_ml_performance(evidence, augmentation):
    with st.expander("Independent IoT-23 ML replay"):
        st.caption("Capture groups were separated before fitting. This held-out cohort is dominated by a single scan family.")
        table = []
        figure = go.Figure()
        studies = {f"grouped/{key}": result for key, result in evidence["baselines"].items()}
        studies.update({key.replace("raw-pcap-v2/", "raw-pcap/"): value for key, value in evidence["candidates"].items()
                        if key.startswith("raw-pcap-v2/")})
        for key, study in studies.items():
            holdout = study["holdout"]
            metrics = holdout["metrics"]
            label = model_label(key)
            table.append({
                "Model": label, "Accuracy": pct(metrics["accuracy"]), "Precision": pct(metrics["precision"]),
                "Recall": pct(metrics["recall"]), "F1": pct(metrics["f1"]), "FPR": pct(metrics["fpr"]),
                "FNR": pct(metrics["fnr"]), "TN": metrics["tn"], "FP": metrics["fp"],
                "FN": metrics["fn"], "TP": metrics["tp"],
            })
            curve = holdout["pr_curve"]
            if curve:
                figure.add_scatter(x=curve["recall"], y=curve["precision"], name=label, mode="lines")
        st.dataframe(table, hide_index=True)
        figure.update_layout(xaxis_title="Malicious recall", yaxis_title="Malicious precision", template="plotly_dark")
        plot(figure, "raw_ml_pr")
        selected = evidence["validation_preferred"].replace("raw-pcap-v2/", "raw-pcap/")
        st.caption(f"{model_label(selected)} led capture-group validation. Check deployment-specific false positives before using it as a default.")
    if augmentation:
        with st.expander("Cross-dataset false-positive study"):
            st.caption("Paired benign Thursday CIC traffic. Both research forests were fitted on separate recordings.")
            st.dataframe([
                {"Model": label, "Benign flows": report["metrics"]["n"],
                 "False positives": report["metrics"]["fp"], "False-positive rate": pct(report["metrics"]["fpr"])}
                for label, report in augmentation["holdout_comparison"].items()
            ], hide_index=True)
            st.caption("The original grouped CIC model used Thursday tabular data. The Thursday excerpt measures benign transfer for the two research forests.")


def filter_flows(flows, agreement, decision, protocols, source, destination, search, scores):
    keep = flows["protocol"].isin(protocols) & flows["model_score"].between(*scores)
    if decision == PREDICTION_FILTERS[1]:
        keep &= flows["prediction"].eq(1)
    elif decision == PREDICTION_FILTERS[2]:
        keep &= flows["prediction"].eq(0)
    elif decision in PREDICTION_FILTERS[3:]:
        keep &= agreement[("flagged_by_any", "flagged_by_all", "model_disagreement")[PREDICTION_FILTERS.index(decision) - 3]]
    for column, query in (("source_ip", source), ("destination_ip", destination)):
        if query:
            keep &= flows[column].str.contains(query, regex=False, case=False)
    if search:
        matches = flows["flow_id"].str.contains(search, regex=False, case=False)
        for column in ("source_ip", "source_port", "destination_ip", "destination_port"):
            matches |= flows[column].astype(str).str.contains(search, regex=False, case=False)
        keep &= matches
    return flows.loc[keep]


def explorer(batch, run_id, open_flow):
    heading("Flow explorer", "Search, filter, and select a flow to inspect.", next(iter(batch.models.values())).summary["filename"])
    key = selected_model(batch, run_id)
    flows = batch.for_model(key).flows
    with st.container(border=True, key="explorer_controls"):
        search = st.text_input("Search flows", placeholder="Flow ID, IP address, or port")
        left, middle, right = st.columns([1.3, 1, 1])
        decision = left.selectbox("Prediction filter", PREDICTION_FILTERS if len(batch.models) > 1 else PREDICTION_FILTERS[:3])
        source = middle.text_input("Source IP contains")
        destination = right.text_input("Destination IP contains")
        left, middle, right = st.columns([1, 1.4, 1])
        protocols = left.multiselect("Protocols", ["TCP", "UDP"], default=["TCP", "UDP"])
        score_range = middle.slider("Model score range", 0.0, 1.0, (0.0, 1.0), 0.01)
        order = right.selectbox("Sort flows", ["Highest score", "Earliest start", "Most bytes"])
    agreement = batch.agreement()
    selected = filter_flows(flows, agreement, decision, protocols, source.strip(), destination.strip(), search.strip(), score_range)
    column = {"Highest score": "model_score", "Earliest start": "start_us", "Most bytes": "transport_payload_bytes"}[order]
    selected = selected.sort_values(column, ascending=order == "Earliest start", kind="stable")
    if not len(selected):
        st.info("No matching flows. Broaden the filters to continue.")
        return
    st.caption(f"{len(selected):,} matching flows · {model_label(key)}")
    left, right = st.columns([1, 3])
    size = left.selectbox("Rows per page", [25, 50, 100], index=1)
    page = int(right.number_input("Page", 1, ceil(len(selected) / size), 1, key=f"page_{run_id}_{len(selected)}_{size}"))
    visible = selected.iloc[(page - 1) * size:page * size]
    table = visible.loc[:, list(TABLE)].drop(columns=["source_port", "destination_port"])
    for prefix in ("source", "destination"):
        ip = visible[f"{prefix}_ip"]
        endpoint = ip.where(~ip.str.contains(":", regex=False), "[" + ip + "]")
        table[f"{prefix}_ip"] = endpoint + ":" + visible[f"{prefix}_port"].astype(str)
    table["start_time"] = visible["start_time"].str.replace("T", " ", regex=False).str.removesuffix("+00:00")
    table["classification"] = visible["classification"].replace({"Suspicious": "⚑ ML flagged", "Benign": "Not ML flagged"})
    if len(batch.models) > 1:
        table["Models flagged"] = agreement.loc[visible.index, "flag_count"]
        for candidate, model in batch.models.items():
            table[f"{model_label(candidate)} score"] = model.scores[visible.index]
            table[f"{model_label(candidate)} prediction"] = pd.Series(model.flags[visible.index], index=visible.index).map(
                {0: "Not ML flagged", 1: "ML flagged"}
            )
    st.dataframe(
        table.rename(columns={**TABLE, "source_ip": "Source endpoint", "destination_ip": "Destination endpoint"}),
        hide_index=True, width="stretch", height=410,
        column_config={"Score": st.column_config.NumberColumn(format="%.4f")},
    )
    selected_id = st.selectbox("Flow to investigate", visible["flow_id"].tolist(), key=f"investigate_{run_id}_{page}")
    st.button("Open flow investigation", type="primary", icon=":material/travel_explore:",
              on_click=open_flow, args=(selected_id,))


def investigate(batch, run_id, flow_id, model_dir, results_dir):
    heading("Flow investigation", "Inspect observed traffic and compare the model assessments.", next(iter(batch.models.values())).summary["filename"])
    if batch.flows.empty:
        st.info("No supported flows to investigate.")
        return
    key = selected_model(batch, run_id)
    ranked = batch.for_model(key).flows.nlargest(min(100, len(batch.flows)), "model_score")
    ids = ranked["flow_id"].tolist()
    if flow_id in set(batch.flows["flow_id"]) and flow_id not in ids:
        ids.insert(0, flow_id)
    flow_id = st.selectbox("Flow ID", ids, index=ids.index(flow_id) if flow_id in ids else 0, key=f"flow_{run_id}_{flow_id}")
    row = batch.flows.loc[batch.flows["flow_id"].eq(flow_id)].iloc[0]
    with st.container(border=True):
        st.subheader("Observed traffic")
        left, right, network = st.columns([1.4, 1.4, 1])
        for col, title, prefix in ((left, "Source", "source"), (right, "Destination", "destination")):
            endpoint = row[f"{prefix}_ip"]
            endpoint = f"[{endpoint}]" if ":" in endpoint else endpoint
            col.markdown(f"**{title}**")
            col.code(f"{endpoint}:{row[f'{prefix}_port']}", language=None)
        network.metric("Protocol", row["protocol"])
        cols = st.columns(4)
        for col, (label, value) in zip(cols, (
            ("Duration", f"{row['flow_duration']:,} µs"), ("Forward packets", f"{row['total_fwd_packets']:,}"),
            ("Backward packets", f"{row['total_backward_packets']:,}"), ("Payload bytes", f"{row['transport_payload_bytes']:,}"),
        )):
            col.metric(label, value)
        st.caption(f"UTC {row['start_time']} to {row['end_time']} · Capture records {row['first_packet']:,}–{row['last_packet']:,}")
        st.caption("The record span may contain packets belonging to other flows.")
    with st.container(border=True):
        st.subheader("Model predictions")
        st.dataframe([
            {"Model": model_label(candidate), "Prediction": "ML flagged" if model.flags[row.name] else "Not ML flagged",
             "Score": model.scores[row.name], "Threshold": model.summary["threshold"]}
            for candidate, model in batch.models.items()
        ], hide_index=True, width="stretch", column_config={"Score": st.column_config.NumberColumn(format="%.5f")})
        st.caption("Investigate flagged flows in context. The stored validation importance below describes the overall model.")
    with st.container(border=True):
        st.subheader("Wireshark display filter")
        st.code(wireshark_filter(row), language=None, wrap_lines=True)
        st.caption("Use the copy control in the code box to paste the filter into Wireshark.")
    with st.expander("Extracted model features"):
        fields = batch.models[key].summary.get("features", FEATURES)
        st.dataframe([{"Feature": name, "Observed value": row[name]} for name in fields], hide_index=True, width="stretch")
        if "packet_ml_score" in row and pd.notna(row["packet_ml_score"]):
            st.caption(f"Single-packet score {row['packet_ml_score']:.5f} · Frame {row['first_packet']}")
        if "anomaly_rank" in row:
            st.caption(f"Anomaly rank against the benign reference {row['anomaly_rank']:.5f}")
    path = results_dir / f"{key}_importance.csv"
    if path.is_file() and (model_dir / f"{key}.json").is_file():
        with st.expander("Global validation importance"):
            data = pd.read_csv(path).nlargest(8, "f1_decrease_mean").set_index("feature")
            st.bar_chart(data["f1_decrease_mean"], color="#6cdec8")
            st.caption("Mean decrease in malicious F1 after shuffling the feature in a validation fold.")


def reports(batch, run_id):
    heading("Export and reports", "Download findings and preserve capture and model provenance.", "Capture workspace")
    key = selected_model(batch, run_id)
    result = batch.for_model(key)
    st.subheader(result.summary["filename"])
    st.caption(f"{model_label(key)} · {result.summary['flows']:,} classified flows")
    names = {
        "classified_flows.csv": "All classified flows",
        "suspicious_flows.csv": "Suspicious flows",
        "summary.json": "Analysis summary",
        "report.html": "Forensic report",
    }
    payloads = export_payloads(result)
    if "signature_evidence.json" in payloads:
        names["signature_evidence.json"] = "Signature and combined evidence"
    columns = st.columns(2)
    for index, (name, label) in enumerate(names.items()):
        column = columns[index % len(columns)]
        mime = {"csv": "text/csv", "json": "application/json", "html": "text/html"}[Path(name).suffix[1:]]
        with column.container(border=True):
            st.markdown(f"**{label}**")
            st.download_button(f"Download {name}", payloads[name], file_name=name, mime=mime,
                               icon=":material/download:", on_click="ignore", width="stretch")
    if len(batch.models) > 1:
        st.subheader("Model comparison exports")
        for col, (name, payload) in zip(st.columns(2), comparison_payloads(batch).items()):
            col.download_button(f"Download {name}", payload, file_name=name,
                                mime="text/csv" if name.endswith(".csv") else "application/json", on_click="ignore")
    st.caption("An uploaded capture has no ground-truth labels. These exports contain observations and model predictions.")


def performance(evidence, history, followup):
    heading("Model performance", "Compare measured outcomes on labeled CIC-IDS2017 benchmark cohorts.", "Research")
    st.caption("The benchmark uses 80/20 splits and five-fold validation. These metrics describe the labeled reference cohorts only.")
    protocol = st.radio("Evaluation protocol", ["grouped", "standard"], horizontal=True,
                        format_func=lambda value: {"grouped": "Grouped split", "standard": "Standard split"}[value])
    study = evidence["protocols"][protocol]
    support = study["test_support"]
    st.caption(
        f"{int(support['0']) + int(support['1']):,} held-out flows · {support['0']:,} benign · {support['1']:,} malicious · "
        f"{study['exact_feature_overlap']:,} exact feature overlaps · {study['connection_overlap_rows']:,} shared connection keys"
    )
    models = study["models"]
    profile_choices = [name for name in next(iter(models.values()))["profiles"]]
    profile = st.selectbox("Operating point", profile_choices)
    records = []
    for name, model in models.items():
        point = model["profiles"][profile]
        if point is None:
            continue
        v, t = point["validation"], point["heldout"]
        records.append({
            "Model": LABELS[name], "Threshold": point["threshold"], "Validation F1": pct(v["f1"]),
            "Accuracy": pct(t["accuracy"]), "Precision": pct(t["precision"]), "Recall": pct(t["recall"]),
            "F1": pct(t["f1"]), "FPR": pct(t["fpr"], 3), "FNR": pct(t["fnr"]),
            "PR-AUC (AP)": pct(t["average_precision"]), "ROC-AUC": pct(t["roc_auc"]),
            "Tune / fit (s)": round(model["fit_tune_seconds"], 2), "Inference (ms)": round(model["inference_seconds"] * 1000, 2),
        })
    st.dataframe(records, hide_index=True, width="stretch", column_config={"Threshold": st.column_config.NumberColumn(format="%.6f")})
    left, right = st.columns(2)
    _chart_panel(left, "Precision–recall curves", charts.benchmark_curves(models, LABELS, "pr_curve"), "pr_curve")
    _chart_panel(right, "ROC curves", charts.benchmark_curves(models, LABELS, "roc_curve"), "roc_curve")
    chosen = st.selectbox("Inspect benchmark model", list(models), format_func=LABELS.get, index=list(models).index(history["study"]["protocols"][protocol]["selected_model"]))
    model = models[chosen]
    if point := model["profiles"][profile]:
        left, right = st.columns(2)
        _chart_panel(left, "Held-out confusion matrix", charts.confusion(point["heldout"]), "confusion")
        _chart_panel(right, "Validation score calibration", charts.reliability(model), "calibration")
    validation = model["validation_calibration"]
    limits = model["heldout_interval"]
    st.caption(
        f"Validation Brier score {validation['brier']:.4f} · calibration error {validation['ece']:.4f} · "
        f"baseline F1 95% interval {pct(limits['f1'][0])}–{pct(limits['f1'][1])} (rounded-feature group bootstrap)"
    )
    with st.expander("Best validation hyperparameters and attack-family support"):
        st.json(model["hyperparameters"])
        st.dataframe([
            {"Original label": name, "Held-out support": row["support"], "Flagged at validated default": row["flagged"]}
            for name, row in model["error_breakdown"].items()
        ], hide_index=True, width="stretch")
    st.subheader("Matched raw capture evidence")
    raw = history["raw_reference_evaluation"]
    rows = []
    for day, outcome in raw.items():
        t = outcome["test_selected"]
        rows.append({"Capture": day.title(), "Paired reference flows": outcome["matched_reference_flows"],
                     "False positives": t["fp"], "Attack recall": pct(t["recall"]), "Missed attacks": t["fn"]})
    if followup.get("paired_followup"):
        paired = followup["paired_followup"]
        t = paired["models"]["grouped/hist_gradient_boosting"]["Validated default"]
        if t:
            rows.append({"Capture": "Tuesday later excerpt", "Paired reference flows": t["n"],
                         "False positives": t["fp"], "Attack recall": pct(t["recall"]), "Missed attacks": t["fn"]})
    st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("The historical Tuesday sample included 14 paired FTP-Patator flows. The deployed model missed all 14.")
    st.caption("Published models make binary predictions. Rare attack families lack adequate independent groups for a reliable category benchmark.")
