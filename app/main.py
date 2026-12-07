"""Upload, scan, and investigate local network captures."""

import json
import logging
import os
from pathlib import Path

import streamlit as st

from app import model_performance, scan_views, views
from network_forensics.evaluation.performance import PROFILE_NAMES
from network_forensics.extraction.flows import Limits, MAX_BYTES, MAX_FLOWS, MAX_PACKETS
from network_forensics.forensics.scan import scan_capture
from network_forensics.forensics import suricata_config as signatures
from network_forensics.inference.analysis import ModelRequest
from network_forensics.inference.ensemble import load_policy, policy_components, required_components
from network_forensics.models.artifacts import load_model, read_metadata

ROOT = Path(__file__).resolve().parents[1]
MODELS = Path(os.environ.get("CS565_MODELS", ROOT / "models/release")).expanduser().resolve()
PAPER = ROOT / "reports/paper"
LOGGER = logging.getLogger(__name__)
PAGES = {"Scan": ":material/radar:", "Results": ":material/monitoring:",
         "Investigate": ":material/search:", "Model Performance": ":material/analytics:",
         "Reports": ":material/description:"}
LABELS = {
    "Reading capture": "Reading capture",
    "Reconstructing flows": "Extracting network activity",
    "Extracting features": "Extracting network activity",
    "Running inference": "Running machine-learning detection",
    "Signature analysis": "Checking known threat signatures",
    "Combining findings": "Combining findings",
    "Preparing the report": "Preparing the report",
}


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


@st.cache_resource(show_spinner=False, max_entries=18, ttl=1800)
def cached_model(path, artifact_revision, sidecar_revision):
    return load_model(path)


def local_model(path):
    return cached_model(str(path), path.stat().st_mtime_ns, path.with_suffix(".json").stat().st_mtime_ns)


def discover(directory):
    options, unavailable = {}, {}
    for path in sorted(directory.glob("*/*.joblib")):
        identity = f"{path.parent.name}/{path.stem}"
        try:
            metadata = read_metadata(path)
            if identity != f"{metadata.get('protocol')}/{metadata.get('model')}":
                raise ValueError("Model identity does not match its bundle path.")
            options[identity] = (path, metadata)
        except (OSError, ValueError) as error:
            unavailable[identity] = str(error)
    return options, unavailable


def navigate(page):
    st.session_state["page"] = page


def open_finding(identifier):
    st.session_state["finding"] = identifier
    navigate("Investigate")


def reset_settings():
    for key in list(st.session_state):
        if key.startswith("setting_"):
            del st.session_state[key]
    # Explicit widget values also reset the current browser form.
    st.session_state.update({
        "setting_mode": "Recommended automatic ensemble",
        "setting_packet": True,
        "setting_anomaly": True,
        "setting_signatures": True,
        "setting_override": False,
        "setting_limits": False,
        "setting_logs": False,
        "setting_profile": "Balanced",
        "setting_policy": "Release ensemble",
    })


def sidebar():
    with st.sidebar:
        st.html(
            '<div class="brand"><span class="brand-mark" aria-hidden="true"></span>'
            '<div><strong>Network Forensics</strong><small>Local capture scanner</small></div></div>'
        )
        for page, icon in PAGES.items():
            st.button(page, key=f"nav_{page}", icon=icon, width="stretch", on_click=navigate, args=(page,),
                      type="primary" if st.session_state["page"] == page else "secondary")
        st.divider()
        st.caption("Captures are processed on this device.")


def recommended_state():
    try:
        return load_policy(MODELS), None
    except ValueError as error:
        return None, str(error)


def validated_points(catalog, keys):
    history = read_json(PAPER / "OPERATING_POINTS.json").get("protocols", {})
    valid = {}
    for profile in ("Maximize F1", "Lower false positives", "Higher recall"):
        values = {}
        for key in keys:
            protocol, model = key.split("/", 1)
            evidence = history.get(protocol, {}).get("models", {}).get(model, {})
            entry = evidence.get("profiles", {}).get(profile)
            if entry is not None and evidence.get("artifact_sha256") == catalog[key]["sha256"]:
                values[key] = entry["threshold"]
        if keys and len(values) == len(keys):
            valid[profile] = values
    return valid


def options(policy, policy_error, catalog, unavailable, detection):
    applied_policy = policy
    with st.expander("Advanced Settings"):
        st.button("Restore Recommended Defaults", on_click=reset_settings, key="reset_settings")
        mode = st.radio("Detection mode", ["Recommended automatic ensemble", "Manual model comparison"],
                        key="setting_mode", horizontal=True)
        use_packet = st.checkbox("Single-packet classification", True, key="setting_packet",
                                 help="Applies only to a flow containing one supported packet.")
        use_anomaly = st.checkbox("Anomaly ranking", True, key="setting_anomaly",
                                  help="Rare behavior appears as supporting evidence.")
        if mode == "Recommended automatic ensemble":
            if (MODELS / "ensemble-optimized.json").is_file():
                selected_policy = st.selectbox("Ensemble configuration", ("Release ensemble", "Optimization research candidate"),
                                               key="setting_policy")
                if selected_policy == "Optimization research candidate":
                    try:
                        policy = load_policy(MODELS, filename="ensemble-optimized.json")
                        applied_policy = policy
                    except ValueError as error:
                        policy, applied_policy, policy_error = None, None, str(error)
                    st.warning("This candidate produced more false alerts on the CIC Monday replay. Use it for comparison.")
            components = policy_components(policy)
            if policy:
                st.caption(f"Validated policy · {policy['name'].replace('_', ' ')}")
                if policy.get("profiles"):
                    profile = st.selectbox("Operating profile", PROFILE_NAMES, key="setting_profile")
                    point = policy["profiles"][profile]
                    st.caption(point["rationale"])
                    if not point["constraint_met"]:
                        st.caption("The development data did not support the target constraints. This profile uses the recorded fallback.")
                    applied_policy = {**policy, "profile": profile, "threshold": point["threshold"]}
                st.json({key: applied_policy[key] for key in ("branches", "threshold", "validation")}, expanded=False)
            else:
                st.warning(policy_error)
            flow_keys = [components[key] for key in components if policy and key in required_components(policy)
                         and key not in {"packet", "anomaly"}]
            preset, threshold, manual_mode = "Validated default", None, "recommended"
        else:
            components = policy_components(policy)
            supervised = [name for name, meta in catalog.items()
                          if meta.get("feature_schema") != "singleton-packet" and meta.get("score_kind") != "anomaly"]
            flow_keys = st.multiselect("Flow classifiers", supervised, default=supervised[:1], key="setting_flow",
                                       format_func=views.model_label)
            manual_mode = st.selectbox("Manual combination", ["manual_any", "manual_majority"],
                                       format_func=lambda value: {"manual_any": "Any selected classifier flags",
                                                                 "manual_majority": "At least half flag"}[value],
                                       key="setting_manual")
            points = validated_points(catalog, flow_keys)
            preset = st.selectbox("Operating point", ["Validated default", *points, "Default 0.5", "Custom"],
                                  key="setting_preset", help="Changes the tradeoff between missed findings and false alerts.")
            threshold = (st.number_input("Custom classifier threshold", min_value=0.0, max_value=1.0, value=0.5,
                                         step=0.01, key="setting_threshold") if preset == "Custom" else
                         0.5 if preset == "Default 0.5" else None)
            st.caption("Manual combinations are exploratory.")
        run_signatures = st.checkbox("Check known threat signatures", True, key="setting_signatures")
        if run_signatures and st.checkbox("Override local signature paths", key="setting_override"):
            locations = []
            for name in signatures.ENV:
                current = getattr(detection.paths, name)
                value = st.text_input(f"Suricata {name}", str(current or ""), key=f"setting_path_{name}")
                locations.append(Path(value).expanduser().resolve() if value else None)
            if all(locations) and signatures.Paths(*locations) != detection.paths:
                detection = signatures.check(signatures.Paths(*locations), "Scan override")
            elif not all(locations):
                detection = signatures.check(signatures.Paths(*locations), "Scan override")
        st.caption(f"Signature engine · {'Ready' if detection.ready else 'Unavailable'}")
        st.json({name: str(getattr(detection.paths, name) or "") for name in signatures.ENV}, expanded=False)
        if not detection.ready:
            st.caption(detection.detail)
        if unavailable:
            st.markdown("**Unavailable model bundles**")
            st.json(unavailable, expanded=False)
        customize = st.checkbox("Customize capture-processing limits", key="setting_limits")
        if customize:
            mb = st.number_input("Size limit (MiB)", 1, MAX_BYTES // 1024**2, MAX_BYTES // 1024**2,
                                 key="setting_size")
            packets = st.number_input("Packet limit", 1, MAX_PACKETS, MAX_PACKETS, key="setting_packets")
            flows = st.number_input("Flow limit", 1, MAX_FLOWS, MAX_FLOWS, key="setting_flows")
            limits = Limits(mb * 1024**2, packets, flows)
        else:
            limits = Limits()
        diagnostics = st.checkbox("Expand processing diagnostics during the scan", key="setting_logs")
    thresholds = points.get(preset, {}) if manual_mode != "recommended" else {}
    requests = [ModelRequest(key, MODELS / (key + ".joblib"), thresholds.get(key, threshold), preset)
                for key in flow_keys]
    auxiliary = [
        ModelRequest(components[key], MODELS / (components[key] + ".joblib"))
        for key, enabled in (("packet", use_packet), ("anomaly", use_anomaly))
        if enabled and key in components and (manual_mode == "recommended" or components[key] in catalog)
    ]
    return requests, auxiliary, detection, run_signatures, limits, manual_mode, diagnostics, applied_policy


def scan_page():
    st.html(
        '<section class="hero"><h1>Scan network traffic</h1>'
        '<p>Upload a packet capture to find connections and known threats worth investigating.</p></section>'
    )
    available, unavailable = discover(MODELS)
    catalog = {name: metadata for name, (_, metadata) in available.items()}
    policy, policy_error = recommended_state()
    detection = signatures.resolve()
    with st.container(border=True, key="upload_panel"):
        st.subheader("Upload a capture")
        capture = st.file_uploader("Packet capture", type=["pcap", "pcapng"], label_visibility="collapsed")
        if capture:
            st.text(f"{capture.name} · {capture.size / 1024**2:.2f} MiB")
        else:
            st.caption(f"PCAP or PCAPNG · Up to {MAX_BYTES // 1024**2} MiB")
        notice = st.empty()
        clicked = st.button("Analyze Capture", icon=":material/play_arrow:", type="primary",
                            disabled=capture is None, width="stretch")
    requests, auxiliary, detection, signatures_on, limits, mode, diagnostics, policy = options(
        policy, policy_error, catalog, unavailable, detection)
    if mode == "recommended":
        configured = {request.key for request in (*requests, *auxiliary)}
        has_ml = bool(policy and all(
            identity in configured and catalog.get(identity, {}).get("sha256") == policy["artifacts"][key]
            for key, identity in policy_components(policy).items() if key in required_components(policy)))
    else:
        has_ml = bool(requests)
    if has_ml and signatures_on and detection.ready:
        notice.caption("Scan ready · ML and signature checks")
    else:
        notice.warning("Limited coverage · " + ("ML " + ("ready" if has_ml else "unavailable") + " · signatures " +
                                                 ("off" if not signatures_on else "ready" if detection.ready else "unavailable")))
    if clicked:
        run_scan(capture, policy, requests, auxiliary, signatures_on, detection, limits, mode, diagnostics)


def run_scan(capture, policy, requests, auxiliary, signatures_on, detection, limits, mode, diagnostics):
    st.session_state["scan"] = None
    st.session_state["finding"] = None
    status = st.status("Reading capture", expanded=diagnostics)
    indicator = None
    entries = []

    def processing(stage, detail):
        label = LABELS.get(stage)
        if label:
            status.update(label=label)
            if not entries or entries[-1] != label:
                entries.append(label)
                status.write(label)
        if diagnostics and detail:
            status.text(detail)

    def progress(read, size):
        nonlocal indicator
        if indicator is None:
            indicator = status.progress(0.0, text="Reading capture bytes")
        indicator.progress(min(read / size, 1.0), text=f"{read:,} of {size:,} bytes read")

    try:
        scan = scan_capture(capture, capture.name, requests, policy=policy, mode=mode, loader=local_model,
                            auxiliary=auxiliary, signatures=signatures_on, signature_settings=detection,
                            limits=limits, progress=progress, stage=processing)
    except (ValueError, OSError) as error:
        LOGGER.warning("Scan failed: %s", error)
        status.update(label="Capture could not be analyzed", state="error")
        st.error(str(error))
        return
    status.update(label="Scan complete", state="complete")
    scan.summary["stages"] = entries
    st.session_state["scan_revision"] += 1
    st.session_state["scan"] = scan
    st.session_state["finding"] = None
    navigate("Results")
    st.rerun()


def main():
    st.set_page_config(page_title="Network Forensics", page_icon=":material/radar:", layout="wide")
    st.html(Path(__file__).with_name("dashboard.css"))
    for key, value in {"page": "Scan", "scan": None, "scan_revision": 0, "finding": None}.items():
        st.session_state.setdefault(key, value)
    sidebar()
    active = st.session_state["scan"]
    page = st.session_state["page"]
    if page == "Scan":
        scan_page()
    elif page == "Model Performance":
        model_performance.render(PAPER, MODELS)
    elif active is None:
        views.heading(page, "Upload and analyze a capture to continue.")
        st.button("Go to Scan", on_click=navigate, args=("Scan",))
    elif page == "Results":
        scan_views.results(active, open_finding, PAPER)
    elif page == "Investigate":
        scan_views.investigate(active, st.session_state["finding"], st.session_state["scan_revision"])
    else:
        scan_views.reports(active)


if __name__ == "__main__":
    main()
