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
