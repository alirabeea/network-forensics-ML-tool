"""Local capture analysis and forensic review workspace."""

from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path

import streamlit as st

from app import views
from network_forensics.extraction.flows import MAX_BYTES, MAX_FLOWS, MAX_PACKETS
from network_forensics.forensics.suricata_config import resolve as suricata_readiness
from network_forensics.inference.analysis import CaptureAnalysis, ModelRequest, analyze_models
from network_forensics.models.artifacts import load_model, read_metadata

ROOT = Path(__file__).resolve().parents[1]
TITLE = "Network Forensics"
LOGGER = logging.getLogger(__name__)
RELEASE = ROOT / "models" / "release"
MODELS = Path(os.environ.get("CS565_MODELS", RELEASE)).resolve()
DEFAULT_RESULTS = RELEASE if MODELS == RELEASE else ROOT / "results" / "experiments" / "course"
RESULTS = Path(os.environ.get("CS565_RESULTS", DEFAULT_RESULTS))
PAPER = ROOT / "reports" / "paper"

PAGES = {
    "Overview": ":material/home:",
    "Capture analysis": ":material/monitoring:",
    "Flow explorer": ":material/table_rows:",
    "Flow investigation": ":material/travel_explore:",
    "Model performance": ":material/query_stats:",
    "Export and reports": ":material/description:",
}


@dataclass
class Run:
    number: int
    batch: CaptureAnalysis
    flow_id: str | None = None


def _read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def discover(directory):
    available, unavailable = {}, {}
    for path in sorted(directory.glob("*/*.joblib")):
        key = f"{path.parent.name}/{path.stem}"
        try:
            metadata = read_metadata(path)
            if key != f"{metadata['protocol']}/{metadata['model']}":
                raise ValueError("Model identity does not match its bundle path.")
            available[key] = (path, metadata)
        except (KeyError, ValueError, OSError) as error:
            unavailable[key] = str(error)
    return available, unavailable


@st.cache_resource(show_spinner=False, max_entries=8, ttl=1800)
def _cached_model(path, artifact_version, metadata_version):
    return load_model(path)


def _load(path):
    return _cached_model(str(path), path.stat().st_mtime_ns, path.with_suffix(".json").stat().st_mtime_ns)


def _page(name):
    st.session_state["page"] = name


def _activate(number):
    st.session_state["active_run"] = number
    _page("Capture analysis")


def _profile_threshold(evidence, key, meta, profile):
    if profile == "Validated default":
        return None
    if profile == "Default 0.5":
        return 0.5
    protocol, name = key.split("/", 1)
    model = evidence.get("protocols", {}).get(protocol, {}).get("models", {}).get(name, {})
    entry = model.get("profiles", {}).get(profile)
    if model.get("artifact_sha256") != meta["sha256"] or entry is None:
        raise ValueError(f"{profile} is unavailable for {views.model_label(key)}.")
    return entry["threshold"]


def _sidebar(active):
    with st.sidebar:
        st.html(
            '<div class="brand"><span class="brand-mark" aria-hidden="true"></span>'
            '<div><strong>Network Forensics</strong><small>CS 565 · Capture workspace</small></div></div>'
        )
        for name, icon in PAGES.items():
            st.button(name, icon=icon, key=f"nav_{name}", width="stretch",
                      type="primary" if name == st.session_state["page"] else "secondary",
                      on_click=_page, args=(name,))
        st.divider()
        st.markdown(":material/lock: **Local processing**")
        if active:
            first = next(iter(active.batch.models.values())).summary
            st.caption(f"Active capture · {first['filename']}")
            st.caption(f"{first['flows']:,} flows · {len(active.batch.models)} model(s)")
        else:
            st.caption("Upload a capture to start an investigation.")


def detection_engines(ml_ready):
    signature = suricata_readiness()
    with st.container(border=True, key="detection_status"):
        st.subheader("Detection engines")
        metrics = (
            ("Machine learning", "Ready" if ml_ready else "Unavailable"),
            ("Suricata", "Ready" if signature.ready else "Unavailable"),
            ("Signature rules", "Loaded" if signature.ready else "Present" if signature.rules_present else "Missing"),
            ("Configuration", "Valid" if signature.ready else "Invalid"),
        )
        for column, (label, value) in zip(st.columns(len(metrics)), metrics, strict=True):
            column.metric(label, value)
        if signature.ready:
            enabled = st.toggle("Run offline signature detection", value=True)
        else:
            st.warning("Signature detection is unavailable. This capture will be analyzed with machine learning only.")
            enabled = True  # Preserve the unavailable engine status in the analysis and export.
        with st.expander("Advanced signature configuration"):
            st.caption(f"{signature.source} · {signature.detail}")
            st.json({
                "Executable": str(signature.paths.executable or "Missing"),
                "YAML": str(signature.paths.config or "Missing"),
                "Rules": str(signature.paths.rules or "Missing"),
                "Suricata version": signature.version or "Unavailable",
                "Loaded rule count": signature.validation.rules_loaded if signature.ready else None,
                "Ruleset provenance": signature.provenance or "No recorded provenance for these rules.",
            })
            st.caption("Restart with CS565_SURICATA_EXECUTABLE, CS565_SURICATA_CONFIG, or CS565_SURICATA_RULES to override discovery.")
    return enabled


def overview(evidence, raw_ml):
    st.html(
        '<section class="hero"><div class="eyebrow">Offline packet capture analysis</div>'
        '<h1>Investigate network traffic</h1>'
        '<p>Turn a packet capture into a searchable flow record. Compare model predictions, inspect connections, '
        'and export findings with Wireshark filters.</p></section>'
    )
    available, unavailable = discover(MODELS)
    extras = {}
    for key, (path, meta) in list(available.items()):
        if meta.get("feature_schema") == "singleton-packet" or meta.get("score_kind") == "anomaly":
            extras[key] = available.pop(key)
    with st.container(key="overview_inputs"):
        upload_col, model_col = st.columns([1.19, 1])
    with upload_col.container(border=True, key="upload_panel"):
        st.subheader("Upload a capture")
        capture = st.file_uploader("Packet capture", type=["pcap", "pcapng"], label_visibility="collapsed")
        st.caption(f"PCAP or PCAPNG · up to {MAX_BYTES // 1024**2} MiB · TCP and UDP")
        if capture:
            st.caption(f"Ready · {capture.size:,} bytes")
    requested = []
    with model_col.container(border=True, key="model_panel"):
        st.subheader("Choose analysis models")
        recommendation = _read_json(MODELS / "recommended.json", {})
        suggested = f"{recommendation.get('protocol')}/{recommendation.get('model')}"
        preferred = raw_ml.get("validation_preferred", "")
        research = preferred.replace("raw-pcap-v2/", "raw-pcap/")
        model_hash = raw_ml.get("candidates", {}).get(preferred, {}).get("artifact_sha256")
        if research not in available or available[research][1]["sha256"] != model_hash:
            research = None
        if not available:
            st.error("No compatible model bundle was found. Check the model directory and scikit-learn version.")
        else:
            options = list(available)
            index = options.index(suggested) if suggested in options else 0
            selected = st.selectbox(
                "Primary model", options, index=index, key="primary_model",
                format_func=lambda key: views.model_label(key) + {
                    suggested: " · Recommended", research: " · Led IoT-23 validation",
                }.get(key, ""),
            )
            additional = st.pills(
                "Compare with", [key for key in options if key != selected], selection_mode="multi",
                format_func=views.model_label, key=f"comparison_{selected}",
            ) if len(options) > 1 else []
            keys = [selected, *additional]
            profiles = ["Validated default", "Default 0.5"]
            for name in ("Maximize F1", "Lower false positives", "Higher recall"):
                try:
                    for key in keys:
                        _profile_threshold(evidence, key, available[key][1], name)
                except ValueError:
                    continue
                profiles.append(name)
            profile = st.selectbox("Operating point", profiles, help="Each model uses its own threshold for this policy.")
            for key in keys:
                path, meta = available[key]
                threshold = _profile_threshold(evidence, key, meta, profile)
                requested.append(ModelRequest(key, path, threshold, profile))
            feature_counts = sorted({len(available[key][1]["features"]) for key in keys})
            inputs = " / ".join(map(str, feature_counts))
            st.caption(f"{len(keys)} selected · {len(available)} compatible models · {inputs} input features per flow")
            if any(key.startswith("raw-pcap/") for key in keys):
                st.caption("IoT-23 research models. Capture-level replay showed strong scan detection with elevated false positives on other traffic.")
            if any(key.startswith("mixed-pcap/") for key in keys):
                st.caption("Mixed-capture research model. Benign transfer was verified on an unseen CIC excerpt. Attack transfer needs new labeled captures.")
        if unavailable:
            with st.expander("Unavailable model bundles"):
                for key, problem in unavailable.items():
                    st.error(f"{key} · {problem}")
    auxiliary = []
    if extras:
        with st.expander("Additional ML evidence"):
            for key, (path, meta) in extras.items():
                label = "Anomaly ranks" if meta.get("score_kind") == "anomaly" else "Score single-packet flows"
                if st.checkbox(label, key=f"auxiliary_{key}"):
                    auxiliary.append(ModelRequest(key, path))
            st.caption("Auxiliary scores appear separately from flow decisions. Anomaly ranks describe rarity against an IoT benign reference.")
    analyze_clicked = st.button("Analyze Capture", type="primary", width="stretch", icon=":material/play_arrow:",
                                disabled=capture is None or not requested)
    enabled = detection_engines(bool(available))
    if analyze_clicked:
        _run_capture(capture, requested, enabled, auxiliary)
    if st.session_state["runs"]:
        st.subheader("Recent analyses")
        for run in st.session_state["runs"]:
            summary = next(iter(run.batch.models.values())).summary
            with st.container(border=True):
                left, right = st.columns([3, 1])
                left.markdown("**" + summary["filename"].replace("<", r"\<").replace(">", r"\>") + "**")
                left.caption(f"{summary['flows']:,} flows · {len(run.batch.models)} model(s) · SHA-256 {summary['capture_sha256'][:12]}…")
                right.button("Open analysis", key=f"open_run_{run.number}", width="stretch", on_click=_activate, args=(run.number,))
    with st.expander("Capture limits and supported traffic"):
        st.write(
            f"The reader accepts {MAX_PACKETS:,} packet records and {MAX_FLOWS:,} flows per capture. "
            "Ethernet and VLAN, raw IP, loopback, and Linux cooked headers are supported. "
            "Fragments, capture cuts that break record framing, and protocols outside TCP and UDP require separate inspection."
        )


def _run_capture(capture, requests, signatures, auxiliary):
    progress_status = st.status("Analyzing capture", expanded=True)
    progress_bar = progress_status.progress(0.0, text="Waiting for capture reader")
    names = {request.key: views.model_label(request.key) for request in requests}

    def on_stage(stage, detail):
        progress_status.write(f"**{stage}** · {names.get(detail, detail)}")

    def on_bytes(done, total):
        progress_bar.progress(min(done / total, 1.0), text=f"Read {done:,} of {total:,} capture bytes")

    try:
        batch = analyze_models(capture, capture.name, requests, progress=on_bytes, stage=on_stage, loader=_load,
                               signatures=signatures, auxiliary=auxiliary)
    except (ValueError, OSError) as error:
        LOGGER.warning("Capture analysis failed: %s", error)
        progress_status.update(label="Capture analysis failed", state="error", expanded=False)
        st.error(str(error), icon=":material/error:")
        return
    number = st.session_state["run_number"] + 1
    st.session_state["run_number"] = number
    st.session_state["runs"] = [Run(number, batch), *st.session_state["runs"][:1]]
    progress_status.update(label=f"Analyzed {len(batch.flows):,} flows", state="complete")
    _activate(number)
    st.rerun()


def main():
    st.set_page_config(page_title=TITLE, page_icon=":material/lan:", layout="wide")
    st.html(Path(__file__).with_name("dashboard.css"))
    for key, value in (("page", "Overview"), ("runs", []), ("active_run", None), ("run_number", 0)):
        st.session_state.setdefault(key, value)
    active = next((run for run in st.session_state["runs"] if run.number == st.session_state["active_run"]), None)
    _sidebar(active)
    page = st.session_state["page"]
    evidence = _read_json(PAPER / "OPERATING_POINTS.json", {})
    raw_ml = _read_json(PAPER / "RAW_ML_EVIDENCE.json", {})
    if page == "Overview":
        overview(evidence, raw_ml)
    elif page == "Model performance":
        history = _read_json(PAPER / "EXPERIMENT_EVIDENCE.json", {})
        if evidence and history:
            views.performance(evidence, history, _read_json(PAPER / "CAPTURE_FOLLOWUP.json", {}))
            if raw_ml:
                views.raw_ml_performance(raw_ml, _read_json(PAPER / "RAW_ML_AUGMENTATION.json", {}))
        else:
            st.error("Published benchmark evidence is missing. Restore the research files.")
    elif active is None:
        views.heading(page, "Upload and analyze a capture to open this workspace.")
        st.button("Go to upload", type="primary", icon=":material/upload_file:", on_click=_page, args=("Overview",))
    elif page == "Capture analysis":
        views.capture_page(active.batch, active.number)
    elif page == "Flow explorer":
        def open_flow(flow_id):
            active.flow_id = flow_id
            _page("Flow investigation")
        views.explorer(active.batch, active.number, open_flow)
    elif page == "Flow investigation":
        views.investigate(active.batch, active.number, active.flow_id, MODELS, RESULTS)
    else:
        views.reports(active.batch, active.number)


if __name__ == "__main__":
    main()
