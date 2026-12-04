"""Opt-in end-to-end test using the genuine labeled one-packet capture."""

import json
import os
from pathlib import Path

import pytest

from network_forensics.forensics.report import export_payloads
from network_forensics.inference.analysis import analyze
from tests.conftest import capture, packet

MODEL = Path("models/release/grouped/hist_gradient_boosting.joblib")


@pytest.mark.real_data
def test_genuine_slammer_and_benign_udp_control():
    path = os.getenv("CS565_SLAMMER_TEST_PCAP")
    if not path:
        pytest.skip("Set CS565_SLAMMER_TEST_PCAP and configure Suricata for the monitored public subnet.")
    with Path(path).open("rb") as source:
        sample = analyze(source, "slammer.pcap", MODEL, signatures=True)
    assert sample.summary["singleton_flows"] == 1
    assert sample.summary["suspicious"] == 0
    findings = json.loads(export_payloads(sample)["signature_evidence.json"])
    assert findings["status"] == "complete", findings
    assert findings["combined_counts"]["signature_only_flows"] == 1
    assert any(
        alert["signature_id"] == 2102003 and alert["extracted_flow_id"] == sample.flows.iloc[0]["flow_id"]
        and alert["wireshark_filter"] == "frame.number == 1"
        for alert in findings["alerts"]
    )
    flow = sample.flows.iloc[0]
    control = packet("192.0.2.1", flow.destination_ip, 15000, 1434, b"benign telemetry control", udp=True)
    benign = analyze(capture([(10, control)]), "control.pcap", MODEL, signatures=True)
    assert benign.signatures["status"] == "complete", benign.signatures
    assert not {2102003, 2102004} & {alert["signature_id"] for alert in benign.signatures["alerts"]}


@pytest.mark.real_data
def test_dashboard_shows_packet_evidence_and_export():
    path = os.getenv("CS565_SLAMMER_TEST_PCAP")
    if not path:
        pytest.skip("Set CS565_SLAMMER_TEST_PCAP and configure Suricata for the monitored public subnet.")
    from streamlit.testing.v1 import AppTest

    capture_path = Path(path)
    app = AppTest.from_file(Path(__file__).resolve().parents[2] / "app/main.py", default_timeout=120).run()
    uploader = app.get("file_uploader")[0]
    if not hasattr(uploader, "set_value"):
        pytest.skip("This Streamlit release does not support AppTest uploads.")
    uploader.set_value((capture_path.name, capture_path.read_bytes(), "application/octet-stream"))
    app.run()
    next(button for button in app.button if button.label == "Analyze Capture").click().run()
    assert not app.exception
    assert {"ML detections", "Signature detections", "Combined findings"} <= {tab.label for tab in app.tabs}
    assert any("insufficient evidence" in item.value for item in app.info)
    assert any(item.label == "Findings" and item.value == "1" for item in app.metric)
    assert any("frame.number == 1" in str(item.value) for item in app.dataframe)
    next(button for button in app.button if button.label == "Export and reports").click().run()
    assert not app.exception
    assert any("signature_evidence.json" in entry.proto.label for entry in app.get("download_button"))
