"""Upload, scan, and investigate local network captures."""

from dataclasses import asdict
import json
import logging
import os
from pathlib import Path

import streamlit as st

from app import model_performance, scan_views, views
from network_forensics.extraction.capture import records
from network_forensics.evaluation.performance import PROFILE_NAMES
from network_forensics.extraction.flows import Limits, MAX_BYTES, MAX_FLOWS, MAX_PACKETS
from network_forensics.forensics.scan import scan_capture
from network_forensics.forensics import suricata_config as signatures
from network_forensics.inference.analysis import ModelRequest
from network_forensics.inference.ensemble import (
    component_path, load_policy, policy_components, required_components, validate_component,
)
from network_forensics.models.artifacts import load_model, read_metadata

ROOT = Path(__file__).resolve().parents[1]
MODELS = Path(os.environ.get("CS565_MODELS", ROOT / "models/release")).expanduser().resolve()
PAPER = ROOT / "reports/paper"
LOGGER = logging.getLogger(__name__)
PAGES = {"Scan": ":material/radar:", "Results": ":material/monitoring:",
         "Investigate": ":material/search:", "Model Performance": ":material/analytics:",
         "Reports": ":material/description:"}
LABELS = {
    "Loading model": "Loading model bundles",
    "Reading capture": "Reading capture",
    "Reconstructing flows": "Extracting network flows",
    "Extracting features": "Preparing traffic features",
    "Running inference": "Running machine-learning detection",
    "Signature analysis": "Checking known threat signatures",
    "Combining findings": "Combining findings",
    "Preparing the report": "Preparing results",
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
    revisions = tuple((path, path.stat().st_mtime_ns)
                      for path in sorted(directory.glob("*/*")) if path.suffix in {".joblib", ".json"})
    return model_catalog(revisions)


@st.cache_data(show_spinner=False, max_entries=4)
def model_catalog(revisions):
    options, unavailable = {}, {}
    for path, _ in revisions:
        if path.suffix != ".joblib":
            continue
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
    if st.session_state["page"] == "Scan" and page != "Scan":
        st.session_state["saved_settings"] = {
            key: st.session_state[key] for key in st.session_state if key.startswith("setting_")
        }
    st.session_state["page"] = page


def open_finding(identifier, disputed=False):
    st.session_state["finding"] = identifier
    revision = st.session_state["scan_revision"]
    st.session_state[f"investigation_mode_{revision}"] = "All flows" if disputed else "Findings"
    st.session_state[f"filter_disagreement_{revision}"] = disputed
    navigate("Investigate")


def reset_settings():
    for key in list(st.session_state):
        if key.startswith("setting_"):
            del st.session_state[key]
    st.session_state["saved_settings"] = {}
    st.session_state["scan_mode_preference"] = False
    st.session_state["signature_toggle"] = False
    # Explicit widget values also reset the current browser form.
    st.session_state.update({
        "setting_mode": "Recommended automatic ensemble",
        "setting_packet": True,
        "setting_anomaly": True,
        "setting_override": False,
        "setting_limits": False,
        "setting_logs": False,
        "setting_profile": "Balanced",
        "setting_policy": "Release ensemble",
    })


def open_settings():
    navigate("Scan")
    st.session_state["open_settings"] = True


def sidebar():
    with st.sidebar:
        st.html(
            '<div class="brand"><span class="brand-mark" aria-hidden="true"></span>'
            '<div><strong>Network Forensics</strong><small>Capture analysis</small></div></div>'
        )
        for page, icon in PAGES.items():
            st.button(page, key=f"nav_{page}", icon=icon, width="stretch", on_click=navigate, args=(page,),
                      type="primary" if st.session_state["page"] == page else "secondary")
        st.button("Settings", icon=":material/settings:", on_click=open_settings, width="stretch")
        st.divider()
        readiness = st.session_state.get("engine_readiness")
        st.caption("LOCAL PROCESSING")
        if st.session_state.get("scan_mode_preference") and readiness:
            st.caption("Suricata ready" if readiness.ready else "Suricata unavailable")
        if "ml_ready" in st.session_state:
            st.caption("ML ready" if st.session_state["ml_ready"] else "ML coverage limited")
        if scan := st.session_state["scan"]:
            st.caption("LATEST CAPTURE")
            st.text(scan.summary["filename"])
            st.caption(scan.summary["scan_mode"])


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


def options(policy, policy_error, catalog, unavailable, detection, requested, panel):
    applied_policy = policy
    with panel:
        st.caption("Settings apply to your next scan. The validated release uses the Balanced profile.")
        st.markdown("**Machine learning**")
        st.button("Restore Recommended Defaults", on_click=reset_settings, key="reset_settings")
        mode = st.radio("Detection mode", ["Recommended automatic ensemble", "Manual model comparison"],
                        key="setting_mode", horizontal=True)
        st.session_state.setdefault("setting_packet", True)
        st.session_state.setdefault("setting_anomaly", True)
        use_packet = st.checkbox("Single-packet classification", key="setting_packet",
                                 help="Applies only to a flow containing one supported packet.")
        use_anomaly = st.checkbox("Anomaly ranking", key="setting_anomaly",
                                  help="Rare behavior appears as supporting evidence.")
        if mode == "Recommended automatic ensemble":
            candidates = {"Release ensemble": "ensemble.json"}
            candidates.update({label: file for label, file in (
                ("Optimization research candidate", "ensemble-optimized.json"),
                ("Adaptive research candidate", "ensemble-adaptive.json"),
            ) if (MODELS / file).is_file()})
            selected_policy = st.selectbox("Ensemble configuration", candidates, key="setting_policy")
            if selected_policy != "Release ensemble":
                try:
                    policy = load_policy(MODELS, filename=candidates[selected_policy])
                    applied_policy = policy
                except ValueError as error:
                    policy, applied_policy, policy_error = None, None, str(error)
                st.warning("Research configuration. Use it to compare findings with the release.")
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
            st.session_state.setdefault("setting_flow", supervised[:1])
            flow_keys = st.multiselect("Flow classifiers", supervised, key="setting_flow",
                                       format_func=views.model_label, max_selections=8)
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
        st.markdown("**Signature engine**")
        paths = detection.paths if detection else signatures.Paths()
        if st.checkbox("Override local signature paths", key="setting_override"):
            locations = []
            for name in signatures.ENV:
                current = getattr(paths, name)
                key = f"setting_path_{name}"
                st.session_state.setdefault(key, str(current or ""))
                value = st.text_input(f"Suricata {name}", key=key)
                locations.append(Path(value).expanduser().resolve() if value else None)
            if requested and signatures.Paths(*locations) != paths:
                detection = signatures.check(signatures.Paths(*locations), "Scan override")
        if detection:
            st.caption(f"Signature engine · {'Ready' if detection.ready else 'Unavailable'}")
            st.json({name: str(getattr(detection.paths, name) or "") for name in signatures.ENV}, expanded=False)
            if not detection.ready:
                st.caption(detection.detail)
        else:
            st.caption("Signature engine · Disabled")
        if unavailable:
            st.markdown("**Unavailable model bundles**")
            st.json(unavailable, expanded=False)
        st.markdown("**Capture limits and diagnostics**")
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
        custom = (manual_mode != "recommended" or applied_policy is None or not use_packet or not use_anomaly
                  or st.session_state.get("setting_policy") not in {None, "Release ensemble"}
                  or st.session_state.get("setting_profile") not in {None, "Balanced"}
                  or st.session_state.get("setting_override") or customize or diagnostics)
        if custom:
            st.warning("Custom settings differ from the recommended configuration.")
    thresholds = points.get(preset, {}) if manual_mode != "recommended" else {}
    requests = [ModelRequest(key, MODELS / (key + ".joblib"), thresholds.get(key, threshold), preset)
                for key in flow_keys]
    auxiliary = [
        ModelRequest(components[key], MODELS / (components[key] + ".joblib"))
        for key, enabled in (("packet", use_packet), ("anomaly", use_anomaly))
        if enabled and key in components and (manual_mode == "recommended" or components[key] in catalog)
    ]
    if manual_mode == "recommended" and applied_policy and applied_policy["schema"] == 2:
        registry = applied_policy["registry"]
        requests = [ModelRequest(key, component_path(MODELS, item["bundle"]), item["threshold"])
                    for key, item in registry.items() if item["kind"] == "flow"]
        auxiliary = [ModelRequest(key, component_path(MODELS, item["bundle"]))
                     for key, item in registry.items() if (item["kind"] == "singleton" and
                                                          (use_packet or item["role"] == "decision"))
                     or (item["kind"] == "anomaly" and use_anomaly)]
    return requests, auxiliary, detection, limits, manual_mode, diagnostics, applied_policy


def models_ready(policy, requests, catalog):
    configured = {request.key: request.path for request in requests}
    for key in required_components(policy):
        bundle = policy_components(policy)[key]
        identity = key if policy["schema"] == 2 else bundle
        if identity not in configured:
            return False
        try:
            metadata = (read_metadata(configured[identity]) if policy["schema"] == 2
                        else catalog[identity])
            validate_component(policy, key, metadata)
        except (ValueError, OSError, KeyError):
            return False
    return True


def update_capture(key):
    st.session_state["selected_capture"] = st.session_state[key]


def remove_capture():
    st.session_state["selected_capture"] = None
    st.session_state["upload_revision"] += 1


def validate_capture(capture, limits):
    if capture.size > limits.max_bytes:
        raise ValueError(f"Choose a capture below {limits.max_bytes / 1024**2:g} MiB or adjust the capture size limit.")
    capture.seek(0)
    try:
        kind, _ = records(capture)
        return kind
    finally:
        capture.seek(0)


def remember_mode():
    st.session_state["scan_mode_preference"] = st.session_state["signature_toggle"]


def scan_page():
    for key, value in st.session_state.get("saved_settings", {}).items():
        st.session_state.setdefault(key, value)
    st.session_state["saved_settings"] = {}
    views.heading("Scan network traffic", "Analyze a packet capture with the validated ML ensemble and optional threat signatures.")
    available, unavailable = discover(MODELS)
    catalog = {name: metadata for name, (_, metadata) in available.items()}
    policy, policy_error = recommended_state()
    requested = st.session_state.setdefault("scan_mode_preference", False)
    st.session_state.setdefault("signature_toggle", requested)
    if requested:
        st.session_state["engine_readiness"] = signatures.resolve()
    detection = st.session_state.get("engine_readiness") if requested else None
    upload, engines = st.columns([1.45, 1], gap="medium")
    with upload, st.container(border=True, key="upload_panel"):
        st.subheader("Packet capture")
        st.caption("Drop a PCAP or PCAPNG here, or browse for a file.")
        key = f"capture_upload_{st.session_state['upload_revision']}"
        st.file_uploader("Upload or replace packet capture", type=["pcap", "pcapng"], key=key,
                         label_visibility="collapsed", on_change=update_capture, args=(key,))
        capture = st.session_state.get("selected_capture")
        file_status = st.empty()
        if capture is not None:
            st.button("Remove capture", icon=":material/close:", on_click=remove_capture)
    with engines, st.container(border=True, key="engine_panel"):
        st.subheader("Detection engines")
        st.toggle("Check known threat signatures", key="signature_toggle",
                  on_change=remember_mode, help="Include local Suricata analysis when the engine is ready.")
        engine_status = st.empty()
        action = st.empty()
    panel = st.expander("Advanced Settings", expanded=st.session_state.pop("open_settings", False))
    requests, auxiliary, detection, limits, mode, diagnostics, policy = options(
        policy, policy_error, catalog, unavailable, detection, requested, panel)
    if mode == "recommended":
        has_ml = bool(policy and models_ready(policy, (*requests, *auxiliary), catalog))
    else:
        has_ml = bool(requests)
    st.session_state["ml_ready"] = has_ml
    hybrid = bool(detection and detection.ready)
    ready = False
    with file_status.container():
        if capture is None:
            st.caption(f"PCAP or PCAPNG · Up to {limits.max_bytes / 1024**2:g} MiB")
        else:
            st.text(capture.name)
            try:
                fmt = validate_capture(capture, limits)
            except ValueError as error:
                st.error(str(error))
            else:
                size = f"{capture.size:,} bytes" if capture.size < 1024 else f"{capture.size / 1024:.1f} KiB"
                st.caption(f"{fmt} · {size} · Ready to scan")
                ready = True
        if st.session_state["scan"] is not None:
            previous = st.session_state["scan"].summary["filename"]
            st.caption(f"Results shows the last completed capture ({previous}) until a new scan completes.")
    with engine_status.container():
        st.markdown("**Hybrid scan**" if hybrid else "**ML-only scan**")
        if hybrid:
            st.caption("Suricata ready. Uses machine learning and known threat signatures.")
        elif requested:
            st.warning("Suricata unavailable. This scan will use ML only.")
            st.caption("See Advanced Settings for configuration details.")
        else:
            st.caption("Suricata disabled. Evaluates traffic using machine learning independently of signatures.")
        if has_ml:
            profile = policy.get("profile", "Balanced") if mode == "recommended" else "Exploratory comparison"
            st.caption(f"Machine learning ready · {profile}")
        else:
            st.warning("The selected ML configuration has limited coverage. Review Advanced Settings.")
    if action.button("Start Comprehensive Scan" if hybrid else "Start ML-Only Scan",
                     icon=":material/play_arrow:", type="primary", disabled=not ready, width="stretch"):
        run_scan(capture, policy, requests, auxiliary, requested, detection, limits, mode, diagnostics)


def run_scan(capture, policy, requests, auxiliary, signatures_on, detection, limits, mode, diagnostics):
    status = st.status("Preparing scan", expanded=diagnostics)
    indicator = None
    entries = []

    def processing(stage, detail):
        if stage == "Extracting features" and indicator is not None:
            indicator.empty()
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
        st.error("Analysis failed. Verify that this capture opens in Wireshark, or try a smaller export.")
        with st.expander("Technical error details"):
            st.text(str(error))
        return
    except Exception:
        LOGGER.exception("Unexpected scan failure")
        status.update(label="Analysis failed", state="error")
        st.error("The scan could not finish. Try again and check the local application log if the problem persists.")
        return
    failed = scan.summary["signatures"]["status"] == "failed"
    status.update(label="Signature detection failed" if failed else "Scan complete",
                  state="error" if failed else "complete")
    st.session_state["scan_feedback"] = failed
    scan.summary["stages"] = entries
    scan.summary["scan_settings"] = {
        "limits": asdict(limits),
        "models_requested": [request.key for request in (*requests, *auxiliary)],
        "signature_requested": signatures_on,
    }
    previous = st.session_state["scan"]
    if previous is not None:
        before, after = previous.summary, scan.summary
        matching_capture = before["capture_sha256"] == after["capture_sha256"]
        same_model_setup = all(before[key] == after[key] for key in ("mode", "threshold", "ensemble"))
        same_models_and_limits = all(before["scan_settings"][key] == after["scan_settings"][key]
                                     for key in ("models_requested", "limits"))
        comparable = {before["signatures"]["status"], after["signatures"]["status"]} == {"complete", "disabled"}
        same_loaded_models = all(
            key in before["models"] and all(model[field] == before["models"][key][field]
                                             for field in ("model_sha256", "threshold"))
            for key, model in after["models"].items()
        ) and before["models"].keys() == after["models"].keys()
        if matching_capture and same_model_setup and same_models_and_limits and same_loaded_models and comparable:
            st.session_state["scan_comparison"] = {
                "Mode": before["scan_mode"], "ML flags": before["ml_flagged_flows"],
                "Unique flagged flows": before["flagged_flows"],
                "Unmatched findings": before["unmatched"] if before["scan_mode"] == "Hybrid" else None,
            }
        else:
            st.session_state.pop("scan_comparison", None)
    st.session_state["scan_revision"] += 1
    st.session_state["scan"] = scan
    st.session_state["finding"] = None
    navigate("Results")
    st.rerun()


def main():
    st.set_page_config(page_title="Network Forensics", page_icon=":material/radar:", layout="wide", initial_sidebar_state="auto")
    st.html(Path(__file__).with_name("dashboard.css"))
    for key, value in {"page": "Scan", "scan": None, "scan_revision": 0, "finding": None, "upload_revision": 0}.items():
        st.session_state.setdefault(key, value)
    active = st.session_state["scan"]
    page = st.session_state["page"]
    if page == "Scan":
        scan_page()
    elif page == "Model Performance":
        model_performance.render(PAPER, MODELS)
    elif page == "Reports":
        scan_views.reports(active, PAPER, navigate)
    elif active is None:
        views.heading(page, "Upload and analyze a capture to continue.")
        st.button("Go to Scan", on_click=navigate, args=("Scan",))
    elif page == "Results":
        feedback = st.session_state.pop("scan_feedback", None)
        if feedback is not None:
            st.toast("Signature detection failed. Review the available evidence." if feedback else "Scan results are ready.",
                     icon=":material/warning:" if feedback else ":material/check_circle:")
        scan_views.results(active, open_finding)
    elif page == "Investigate":
        scan_views.investigate(active, st.session_state["finding"], st.session_state["scan_revision"])
    sidebar()


if __name__ == "__main__":
    main()
