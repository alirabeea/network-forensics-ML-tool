"""Local Streamlit workflow for investigating previously collected captures."""

import json
import logging
import os
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from network_forensics.extraction.flows import MAX_BYTES
from network_forensics.extraction.schema import FEATURES
from network_forensics.forensics.report import export_payloads, wireshark_filter
from network_forensics.inference.analysis import analyze
from network_forensics.models.artifacts import load_model, read_metadata

ROOT = Path(__file__).resolve().parents[1]
LOGGER = logging.getLogger(__name__)
TITLE = "Machine Learning for Network Traffic Forensic Analysis"
COURSE_MODELS = ROOT / "models" / "course"
RELEASE_MODELS = ROOT / "models" / "release"
default_models = COURSE_MODELS if (COURSE_MODELS / "recommended.json").is_file() else RELEASE_MODELS
MODELS = Path(os.environ.get("CS565_MODELS", default_models))
default_results = RELEASE_MODELS if MODELS.resolve() == RELEASE_MODELS else ROOT / "results" / "experiments" / "course"
RESULTS = Path(os.environ.get("CS565_RESULTS", default_results))
LABELS = {"logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
          "hist_gradient_boosting": "Histogram Gradient Boosting"}
TABLE = {
    "flow_id": "Flow", "classification": "Prediction", "model_score": "Score",
    "source_ip": "Source IP", "source_port": "Source port", "destination_ip": "Destination IP",
    "destination_port": "Destination port", "protocol": "Protocol", "start_time": "Start (UTC)",
    "flow_duration": "Duration (µs)", "total_fwd_packets": "Forward packets",
    "total_backward_packets": "Backward packets", "cic_payload_bytes": "CIC length bytes",
    "transport_payload_bytes": "Transport payload bytes",
}


@st.cache_resource(show_spinner=False, ttl=1800)
def cached_model(path, model_mtime, metadata_mtime):
    return load_model(path)


@st.cache_data(show_spinner=False, max_entries=1)
def cached_payloads(analysis):
    return export_payloads(analysis)


def discover():
    found = {}
    for path in sorted(MODELS.glob("*/*.joblib")):
        try:
            found[path] = read_metadata(path)
        except (ValueError, OSError) as exc:
            LOGGER.warning("Model %s unavailable: %s", path.name, exc)
    return found


def capture_view(result):
    summary, flows = result.summary, result.flows
    st.subheader(summary["filename"])
    st.caption(
        f"{summary['format']} • {summary['capture_start']} to {summary['capture_end']} • "
        f"{LABELS.get(summary['model'], summary['model'])} ({summary['protocol']}) • "
        f"threshold {summary['threshold']:.5f}"
    )
    metrics = st.columns(5)
    metrics[0].metric("Packets read", f"{summary['packets']:,}")
    metrics[1].metric("Flows", f"{summary['flows']:,}")
    metrics[2].metric("Benign", f"{summary['benign']:,}")
    metrics[3].metric("Suspicious", f"{summary['suspicious']:,}")
    metrics[4].metric("Flagged", f"{summary['flagged_fraction']:.2%}")
    st.caption(
        f"{summary['unsupported_packets']:,} unsupported packets · {summary['malformed_packets']:,} malformed · "
        f"{summary['truncated_packets']:,} snaplen-truncated · "
        f"extraction {summary['extraction_seconds']:.2f} s · inference {summary['inference_seconds']:.3f} s"
    )
    with st.expander("Capture provenance"):
        st.json({key: value for key, value in summary.items() if key != "scope"})
    st.caption("Suspicious flows are model predictions that require investigator review. Scores are uncalibrated.")
    view, inspect, export = st.tabs(["Flow table", "Inspect a flow", "Export"])
    with view:
        timeline = flows.assign(minute=pd.to_datetime(flows["start_time"], utc=True, errors="coerce").dt.floor("min"))
        series = timeline.groupby(["minute", "classification"]).size().rename("Flows").reset_index()
        figure = px.bar(
            series, x="minute", y="Flows", color="classification", labels={"minute": "UTC", "classification": "Prediction"},
            color_discrete_map={"Benign": "#3364a0", "Suspicious": "#b44822"}, height=275,
        )
        figure.update_layout(margin=dict(l=8, r=8, t=12, b=8))
        st.plotly_chart(figure, use_container_width=True)
        left, center, right = st.columns(3)
        classes = left.multiselect("Prediction", ["Suspicious", "Benign"], default=["Suspicious", "Benign"])
        protocols = center.multiselect("Protocol", ["TCP", "UDP"], default=["TCP", "UDP"])
        endpoint = right.text_input("Endpoint contains")
        keep = flows["classification"].isin(classes) & flows["protocol"].isin(protocols)
        if endpoint:
            keep &= flows["source_ip"].str.contains(endpoint, regex=False) | flows["destination_ip"].str.contains(endpoint, regex=False)
        selection = flows.loc[keep].sort_values("model_score", ascending=False)
        st.caption(f"{len(selection):,} matching flows. Select a column header to sort.")
        st.dataframe(selection.loc[:, list(TABLE)].rename(columns=TABLE), hide_index=True, use_container_width=True)
    with inspect:
        ranked = flows.sort_values("model_score", ascending=False)
        id_index = ranked.set_index("flow_id")
        flow_id = st.selectbox("Flow ID", id_index.index, help="Highest model scores appear first.")
        record = id_index.loc[flow_id]
        st.write(f"**{record['classification']}** with model score **{record['model_score']:.4f}**")
        st.code(wireshark_filter(record), language=None)
        st.caption(
            f"Capture record ordinals {record['first_packet']:,} to {record['last_packet']:,}. "
            "Other flows may have records inside this range."
        )
        st.dataframe(
            pd.DataFrame({"Characteristic": record.index, "Value": record.map(str).values}),
            hide_index=True, use_container_width=True,
        )
        importance = RESULTS / summary["protocol"] / f"{summary['model']}_importance.csv"
        bundled = MODELS / summary["protocol"] / f"{summary['model']}.json"
        if importance.is_file() and bundled.is_file():
            validation = pd.read_csv(importance).nlargest(8, "f1_decrease_mean")
            st.subheader("Global validation importance")
            st.bar_chart(validation.set_index("feature")["f1_decrease_mean"])
            st.caption("Mean decrease in malicious-class F1 after shuffling a feature on a training validation fold. This describes model association across flows.")
        st.caption(f"{len(FEATURES)} verified predictive features. Endpoints and timestamps support manual review.")
    with export:
        payloads = cached_payloads(result)
        for column, (name, payload) in zip(st.columns(4), payloads.items()):
            mime = {"csv": "text/csv", "json": "application/json", "html": "text/html"}[name.rsplit(".", 1)[1]]
            column.download_button(name.replace("_", " "), payload, name, mime)


def main():
    st.set_page_config(page_title=TITLE, layout="wide")
    st.title(TITLE)
    st.write("Upload an offline packet capture to rank TCP and UDP flows for forensic review.")
    available = discover()
    if not available:
        st.error("No compatible trained models found. Run the training commands in README.md or set CS565_MODELS to a trusted model folder.")
        return
    ordered = list(available)
    try:
        selected = json.loads((MODELS / "recommended.json").read_text())
        path = MODELS / selected["protocol"] / f"{selected['model']}.joblib"
        default = ordered.index(path)
    except (OSError, ValueError, KeyError, TypeError):
        default = 0
    def clear_analysis():
        st.session_state.pop("analysis", None)

    controls, upload = st.columns([2, 3])
    model = controls.selectbox(
        "Trained model", ordered, index=default, on_change=clear_analysis,
        format_func=lambda p: f"{LABELS.get(p.stem, p.stem)} · {p.parent.name}",
    )
    meta = available[model]
    threshold = controls.number_input(
        "Flag threshold", 0.0, 1.0, float(meta["threshold"]), 0.01, format="%.6f",
        key=f"threshold_{model}", on_change=clear_analysis, help="Defaults to the threshold selected on training-fold predictions.",
    )
    capture = upload.file_uploader(
        "Packet capture", type=["pcap", "pcapng"], key="capture",
        on_change=clear_analysis,
        help=f"Classic PCAP or PCAPNG, up to {MAX_BYTES // 1024**2} MiB.",
    )
    if upload.button("Analyze capture", type="primary", disabled=capture is None):
        st.session_state.pop("analysis", None)
        progress_bar = st.progress(0, text="Reading capture and reconstructing flows")
        try:
            loaded = cached_model(str(model), model.stat().st_mtime_ns, model.with_suffix(".json").stat().st_mtime_ns)
            st.session_state["analysis"] = analyze(
                capture, capture.name, model, threshold=threshold, loaded=loaded,
                progress=lambda done, total: progress_bar.progress(min(done / total, 1.0), text="Extracting flow features"),
            )
        except (ValueError, OSError) as exc:
            LOGGER.warning("Analysis failed for %s: %s", capture.name, exc)
            st.error(str(exc))
        finally:
            progress_bar.empty()
    if "analysis" in st.session_state:
        capture_view(st.session_state["analysis"])


if __name__ == "__main__":
    main()
