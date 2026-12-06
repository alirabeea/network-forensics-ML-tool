import io
import json

import pandas as pd
import pytest

from network_forensics.forensics.signatures import combined_counts, correlate, read_alerts, run_signatures


def test_correlation_requires_unique_tuple_time_and_packet_span():
    flow = {"flow_id": "F1", "source_ip": "192.0.2.1", "destination_ip": "198.51.100.1",
            "source_port": 50, "destination_port": 53, "protocol": "UDP",
            "start_us": 10_000_000, "end_us": 11_000_000,
            "first_packet": 1, "last_packet": 3, "prediction": 1}
    original = {"event_type": "alert", "timestamp": "1970-01-01T00:00:10.500000+0000",
                "pcap_cnt": 2, "src_ip": "198.51.100.1", "dest_ip": "192.0.2.1",
                "src_port": 53, "dest_port": 50, "proto": "UDP",
                "alert": {"signature_id": 42, "signature": "Test evidence"}}
    out_of_span = {**original, "pcap_cnt": 8}
    alerts = read_alerts(map(json.dumps, [{"event_type": "flow"}, original, out_of_span, out_of_span]))
    flows = pd.DataFrame([flow])
    paired = correlate(alerts, flows)
    assert [alert["extracted_flow_id"] for alert in paired] == ["F1", None, None]
    assert paired[0]["signature_id"] == 42
    assert paired[0]["wireshark_filter"] == "frame.number == 2"
    assert combined_counts(flows, paired) == {
        "ml_only": 0, "signature_only_flows": 0, "both": 1,
        "unmatched_findings": 1, "combined": 2, "unflagged_flows": 0,
    }
    ambiguous = pd.DataFrame([flow, {**flow, "flow_id": "F2"}])
    assert correlate(alerts[:1], ambiguous)[0]["extracted_flow_id"] is None


def test_missing_rules_preserves_unavailable_status(monkeypatch):
    monkeypatch.setenv("CS565_SURICATA_RULES", "/missing/cs565-suricata.rules")
    result = run_signatures(io.BytesIO(), pd.DataFrame())
    assert result["status"] == "unavailable"
    assert result["alerts"] == []


def test_engine_failure_is_distinct_from_a_completed_scan(tmp_path, monkeypatch):
    from network_forensics.forensics import signatures
    from network_forensics.data.cicids import file_sha256
    from network_forensics.forensics import suricata_config as sc

    config = tmp_path / "config.yaml"
    rules = tmp_path / "snapshot.rules"
    for path in (config, rules):
        path.touch()
    paths = sc.Paths(tmp_path / "suricata", config, rules)
    valid = sc.Validation("fixture", 1, file_sha256(config), file_sha256(rules))
    monkeypatch.setattr(sc, "resolve", lambda: sc.Readiness(paths, "test", "", True, valid))
    monkeypatch.setattr(sc, "run", _failed_process)
    result = run_signatures(io.BytesIO(b"capture"), pd.DataFrame())
    assert result["status"] == "failed"
    assert result["alerts"] == []
    assert "configuration rejected" in result["detail"]


def _failed_process(args, timeout):
    from subprocess import CalledProcessError

    raise CalledProcessError(1, args, output="configuration rejected")


@pytest.mark.parametrize("record", ["{", '{"event_type": "alert", "alert": {}}'])
def test_malformed_eve_alert_does_not_look_like_a_clean_scan(record):
    with pytest.raises(ValueError, match="EVE record on line 2"):
        read_alerts(["\n", record])


def test_capture_checksum_diagnostics_do_not_flag_otherwise_unflagged_flows():
    flows = pd.DataFrame([{"flow_id": "F1", "prediction": 0}, {"flow_id": "F2", "prediction": 1}])
    diagnostics = [{"gid": 1, "signature_id": 2200074, "extracted_flow_id": flow_id, "pcap_cnt": 1}
                   for flow_id in ("F1", "F2", None)]
    assert combined_counts(flows, diagnostics) == {
        "ml_only": 1, "signature_only_flows": 0, "both": 0,
        "unmatched_findings": 0, "combined": 1, "unflagged_flows": 1,
    }
