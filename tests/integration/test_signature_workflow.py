"""Opt-in end-to-end test using the genuine labeled one-packet capture."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from network_forensics.forensics.report import export_payloads
from network_forensics.forensics.signatures import checksum_diagnostic, read_alerts
from network_forensics.forensics.suricata_config import loaded_count, resolve
from network_forensics.inference.analysis import ModelRequest, analyze, analyze_models
from tests.conftest import capture, packet

MODEL = Path("models/release/grouped/hist_gradient_boosting.joblib")


@pytest.mark.real_data
def test_genuine_slammer_and_benign_udp_control():
    path = os.getenv("CS565_SLAMMER_TEST_PCAP")
    if not path:
        pytest.skip("Run setup and set CS565_SLAMMER_TEST_PCAP.")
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
        pytest.skip("Run setup and set CS565_SLAMMER_TEST_PCAP.")
    from streamlit.testing.v1 import AppTest

    capture_path = Path(path)
    app = AppTest.from_file(Path(__file__).resolve().parents[2] / "app/main.py", default_timeout=120).run()
    assert not app.toggle(key="signature_toggle").value
    app.toggle(key="signature_toggle").set_value(True).run()
    assert any("Suricata ready" in row.value for row in app.caption)
    assert app.radio(key="setting_mode").value == "Recommended automatic ensemble"
    uploader = app.get("file_uploader")[0]
    if not hasattr(uploader, "set_value"):
        pytest.skip("This Streamlit release does not support AppTest uploads.")
    uploader.set_value((capture_path.name, capture_path.read_bytes(), "application/octet-stream"))
    app.run()
    next(button for button in app.button if button.label == "Start Comprehensive Scan").click().run()
    assert not app.exception
    assert any(item.label == "Unique flagged flows" and item.value == "1" for item in app.metric)
    assert any(item.label == "ML flagged" and item.value == "0" for item in app.metric)
    assert any(item.label == "Signature only" and item.value == "1" for item in app.metric)
    next(button for button in app.button if button.label == "Open finding").click().run()
    assert not app.exception
    assert any("frame.time_epoch" in code.value for code in app.code)
    next(button for button in app.button if button.label == "Reports").click().run()
    assert not app.exception
    assert any("Download signature evidence" == entry.proto.label for entry in app.get("download_button"))


@pytest.mark.real_data
@pytest.mark.parametrize(("variable", "expected_flows"), [
    ("CS565_SLAMMER_TEST_PCAP", 1), ("CS565_SET6_TEST_PCAP", 38),
])
def test_application_preserves_independent_native_eve(tmp_path, variable, expected_flows):
    value = os.getenv(variable)
    if not value:
        pytest.skip(f"Run setup and set {variable}.")
    capture_path = Path(value)
    result = resolve()
    assert result.ready, result.detail
    native = subprocess.run(
        [str(result.paths.executable), "-c", str(result.paths.config), "-S", str(result.paths.rules),
         "-v", "--init-errors-fatal", "-l", str(tmp_path), "-r", str(capture_path), "--runmode", "single"],
        capture_output=True, text=True, check=True, timeout=180,
    )
    assert loaded_count(native.stdout + native.stderr) == result.validation.rules_loaded
    with (tmp_path / "eve.json").open() as log:
        expected = read_alerts(log)
    assert expected
    requests = [ModelRequest(artifact.stem, artifact) for artifact in sorted(MODEL.parent.glob("*.joblib"))]
    assert len(requests) == 3
    with capture_path.open("rb") as source:
        batch = analyze_models(source, capture_path.name, requests, signatures=True)
    assert len(batch.flows) == expected_flows
    assert all(model.summary["suspicious"] == 0 for model in batch.models.values())
    evidence = json.loads(export_payloads(batch.for_model(MODEL.stem))["signature_evidence.json"])
    assert evidence["status"] == "complete", evidence
    actual = [{name: alert[name] for name in expected[0]} for alert in evidence["alerts"]]
    # Some EVE flow identifiers depend on process-local engine state.
    def stable(event):
        return json.dumps({key: value for key, value in event.items() if key != "flow_id"}, sort_keys=True)

    assert sorted(map(stable, actual)) == sorted(map(stable, expected))
    flows = batch.flows.set_index("flow_id")
    matched = set()
    for alert in evidence["alerts"]:
        if alert["extracted_flow_id"] is None:
            continue
        flow = flows.loc[alert["extracted_flow_id"]]
        matched.add(flow.name)
        assert flow.protocol == alert["proto"]
        assert {(flow.source_ip, flow.source_port), (flow.destination_ip, flow.destination_port)} == {
            (alert["src_ip"], alert["src_port"]), (alert["dest_ip"], alert["dest_port"]),
        }
        if alert["pcap_cnt"] is not None:
            assert flow.first_packet <= alert["pcap_cnt"] <= flow.last_packet
    assert evidence["combined_counts"]["signature_only_flows"] == len(matched)
    if expected_flows > 1:
        assert 0 < len(matched) < expected_flows
    else:
        assert len(matched) == 1


@pytest.mark.real_data
@pytest.mark.parametrize("sample", ["wireshark-http.pcap", "wireshark-redirects.pcapng", "tcpdump-dns-udp.pcap"])
def test_benign_controls_do_not_generate_signature_findings(sample):
    if not os.getenv("CS565_BENIGN_SIGNATURE_TESTS"):
        pytest.skip("Run setup, acquire the controls and set CS565_BENIGN_SIGNATURE_TESTS=1.")
    with (Path("data/raw") / sample).open("rb") as source:
        analysis = analyze(source, sample, MODEL, signatures=True)
    evidence = json.loads(export_payloads(analysis)["signature_evidence.json"])
    assert evidence["status"] == "complete", evidence
    assert all(checksum_diagnostic(alert) for alert in evidence["alerts"])
    assert evidence["combined_counts"]["signature_only_flows"] == 0
