import io
from pathlib import Path
import json

import numpy as np
import pandas as pd

from network_forensics.extraction.flows import PcapExtractor
from network_forensics.forensics.scan import consolidate, export_scan, scan_capture
from network_forensics.inference.analysis import CaptureAnalysis, ModelRequest
from network_forensics.inference.ensemble import load_policy, required_components, score_policy
from tests.conftest import capture


def test_release_vote_uses_pinned_models_and_abstains_on_missing_component():
    policy = load_policy(Path("models/release"))
    assert required_components(policy) == {"lr", "forest", "boost"}
    scores = {key: np.array([1., 1., 1.]) for key in ("lr", "forest", "boost")}
    scores["lr"][1] = 0
    scores["boost"][2] = np.nan
    result = score_policy(policy, scores, [True, False, True])
    assert result[0] >= policy["threshold"]
    assert result[1] < policy["threshold"]
    assert np.isnan(result[2])
    del scores["forest"]
    assert np.isnan(score_policy(policy, scores, [True, False, True])).all()


def test_packet_specialist_does_not_score_multi_packet_flows():
    branches = [
        {"scope": "singleton", "method": "raw", "inputs": ["packet"]},
        {"scope": "multi", "method": "raw", "inputs": ["lr"]},
    ]
    scores = {"packet": np.array([0.9, np.nan]), "lr": np.array([0.1, 0.3])}
    np.testing.assert_allclose(score_policy({"branches": branches}, scores, [True, False]), [0.9, 0.3])


def test_consolidation_deduplicates_and_exports_counts(traffic):
    frame = PcapExtractor().extract(capture(traffic)).flows
    flow_id = frame.iloc[0]["flow_id"]
    alert = {"signature": "Test evidence", "extracted_flow_id": flow_id, "pcap_cnt": 1,
             "src_ip": "192.0.2.1", "dest_ip": "198.51.100.2", "proto": "TCP",
             "timestamp": "1970-01-01T00:00:10Z", "wireshark_filter": "frame.number == 1"}
    unmatched = {**alert, "extracted_flow_id": None, "pcap_cnt": 50}
    batch = CaptureAnalysis(frame, {}, 0.1, {"status": "complete", "alerts": [alert, alert, unmatched, unmatched]},
                            {"packets": 5, "supported_packets": 5, "filename": "sample.pcap", "capture_sha256": "x"})
    scan = consolidate(batch, np.array([0.9, np.nan]), 0.5, None, "recommended")
    scan.summary["analysis_seconds"] = 0.1
    assert scan.flows["finding_source"].tolist() == ["Both methods", "Insufficiently analyzed"]
    assert scan.summary["flagged_flows"] == 1 and scan.summary["unmatched"] == 1
    assert scan.summary["flagged_fraction"] == 0.5
    payloads = export_scan(scan)
    assert json.loads(payloads["summary.json"])["both"] == 1
    assert len(pd.read_csv(io.BytesIO(payloads["findings.csv"]))) == 2
    assert b"Technical appendix" in payloads["report.html"]


def test_missing_bundle_has_no_artificial_benign_decision(tmp_path, traffic):
    policy = load_policy("models/release")
    result = scan_capture(capture(traffic), "missing.pcap", [ModelRequest("missing", tmp_path / "x.joblib")],
                          policy=policy, signatures=False)
    assert result.summary["ml_assessed_flows"] == 0 and result.summary["insufficient"] == 2
    assert result.summary["flagged_fraction"] is None
    assert result.flows["ml_flagged"].isna().all()
    assert result.summary["issues"]["missing"]


def test_ui_restore_defaults(monkeypatch):
    from streamlit.testing.v1 import AppTest
    from network_forensics.forensics import suricata_config as sc

    monkeypatch.setattr(sc, "resolve", lambda: sc.Readiness(sc.Paths(), "test", "Unavailable"))
    app = AppTest.from_file(Path(__file__).resolve().parents[2] / "app/main.py").run()
    assert app.radio(key="setting_mode").value == "Recommended automatic ensemble"
    app.radio(key="setting_mode").set_value("Manual model comparison").run()
    app.checkbox(key="setting_packet").uncheck().run()
    app.checkbox(key="setting_signatures").uncheck().run()
    app.button(key="reset_settings").click().run()
    assert not app.exception
    assert app.radio(key="setting_mode").value == "Recommended automatic ensemble"
    assert app.checkbox(key="setting_packet").value
    assert app.checkbox(key="setting_signatures").value
