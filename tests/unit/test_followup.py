import ipaddress
import io
import struct

import dpkt
import numpy as np
import pandas as pd
import pytest

from app.views import PREDICTION_FILTERS, filter_flows
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.evaluation.operating_points import calibration, cluster_intervals, select_profiles
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.forensics.report import comparison_payloads
from network_forensics.inference.analysis import ModelRequest, analyze_models
from tests.conftest import capture


def test_two_predictions_share_one_extraction(traffic, trusted_model):
    stages, positions = [], []
    requests = [
        ModelRequest("normal", trusted_model, 0.0),
        ModelRequest("audit", trusted_model, 1.0),
    ]
    batch = analyze_models(capture(traffic), "trace.pcap", requests, stage=lambda name, _: stages.append(name),
                           progress=lambda done, total: positions.append((done, total)))
    assert stages == [
        "Loading model", "Loading model",
        "Reading capture", "Reconstructing flows", "Extracting features",
        "Running inference", "Running inference", "Preparing results",
    ]
    assert positions and positions[-1][0] == positions[-1][1]
    assert batch.models["normal"].summary["packet_protocols"] == {"TCP": 3, "UDP": 2}
    assert batch.models["normal"].summary["suspicious"] == 2
    assert batch.models["audit"].summary["suspicious"] == 0
    np.testing.assert_array_equal(batch.models["normal"].scores, batch.models["audit"].scores)
    agreement = batch.agreement()
    assert agreement["model_disagreement"].all() and not agreement["flagged_by_all"].any()
    filtered = filter_flows(batch.for_model("normal").flows, agreement, PREDICTION_FILTERS[5],
                            ["TCP"], "192.0.", "198.51.", "80", (0.0, 1.0))
    assert filtered["protocol"].tolist() == ["TCP"]
    payloads = comparison_payloads(batch)
    rows = pd.read_csv(io.BytesIO(payloads["model_comparison.csv"]))
    assert rows["normal classification"].tolist() == ["Suspicious", "Suspicious"]
    assert rows["audit classification"].tolist() == ["Benign", "Benign"]
    assert rows["model_disagreement"].all()
    with pytest.raises(ValueError, match="distinct models"):
        analyze_models(capture(traffic), "x.pcap", [requests[0], requests[0]])


def test_validation_profiles_and_group_intervals():
    y, p = np.array([0, 0, 0, 1, 1, 1]), np.array([0.01, 0.05, 0.60, 0.15, 0.70, 0.80])
    profiles = select_profiles(y, p, fpr_cap=0, recall_floor=1)
    assert profiles["Lower false positives"] == 0.70
    assert profiles["Higher recall"] == 0.15
    assert score_metrics(y, p, profiles["Lower false positives"])["fpr"] == 0
    assert score_metrics(y, p, profiles["Higher recall"])["recall"] == 1
    assert calibration(y, p)["brier"] == pytest.approx(np.mean((y - p) ** 2))
    intervals = cluster_intervals(y, p, 0.5, np.arange(6), draws=50)
    assert 0 <= intervals["f1"][0] <= intervals["f1"][1] <= 1
    with pytest.raises(ValueError, match="requires both"):
        select_profiles([0, 0], [0.0, 0.1])


def _ipv6(next_header, extension, payload):
    addresses = ipaddress.IPv6Address("2001:db8::1").packed + ipaddress.IPv6Address("2001:db8::2").packed
    network = struct.pack(">IHBB", 6 << 28, len(extension) + len(payload), next_header, 64) + addresses
    return b"\0" * 12 + b"\x86\xdd" + network + extension + payload


def test_ipv6_options_leave_udp_features_intact():
    udp = bytes(dpkt.udp.UDP(sport=12345, dport=53, ulen=11, data=b"dns"))
    valid = _ipv6(0, bytes((60, 0)) + b"\0" * 6 + bytes((17, 0)) + b"\0" * 6, udp)
    no_options = _ipv6(17, b"", udp)
    fragment = _ipv6(44, b"\x11" + b"\0" * 7, udp)
    broken = _ipv6(0, b"\x11\x05" + b"\0" * 5, udp)
    result = PcapExtractor().extract(capture([(1, valid), (1.5, no_options), (2, fragment), (3, broken)], ng=True))
    assert len(result.flows) == 1
    row = result.flows.iloc[0]
    assert row["source_ip"] == "2001:db8::1"
    assert row["total_fwd_packets"] == 2 and row["total_length_of_fwd_packets"] == 6
    assert result.stats.unsupported_reasons == {"IPv6 fragment": 1}
    assert result.stats.link_types == {"1": 4}
    assert result.stats.malformed_packets == 1


def test_incompatible_bundle_is_discovered_as_unavailable(tmp_path, trusted_model):
    import json
    from shutil import copyfile

    from app.main import discover

    source = trusted_model.with_suffix(".json")
    sidecar = json.loads(source.read_text())
    grouped = tmp_path / "standard"
    grouped.mkdir()
    model = grouped / "logistic_regression.joblib"
    copyfile(trusted_model, model)
    sidecar["schema_hash"] = "incompatible"
    model.with_suffix(".json").write_text(json.dumps(sidecar))
    available, unavailable = discover(tmp_path)
    assert not available
    assert "incompatible" in unavailable["standard/logistic_regression"].lower()
