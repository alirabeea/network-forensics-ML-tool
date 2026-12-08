import json
from pathlib import Path

import numpy as np
import pytest

from app.model_performance import percent
from network_forensics.data.cicids import file_sha256
from network_forensics.forensics.scan import scan_capture
from network_forensics.inference.analysis import ModelRequest
from network_forensics.inference.ensemble import (
    component_path, load_policy, policy_components, route_policy, score_policy, validate_component,
)
from network_forensics.models.artifacts import read_metadata
from tests.conftest import capture

RELEASE = Path("models/release")
FILE = "ensemble-adaptive.json"


def test_release_cutoff_requires_all_three_votes():
    policy = load_policy(RELEASE)
    states = np.array([[int(bit) for bit in f"{index:03b}"] for index in range(8)])
    scores = score_policy(policy, dict(zip(("lr", "forest", "boost"), states.T, strict=True)), [False] * 8)
    assert (scores >= policy["threshold"]).tolist() == [False] * 7 + [True]


def test_adaptive_pinned_artifacts_and_runtime(traffic):
    policy = load_policy(RELEASE, filename=FILE)
    recorded = json.loads(Path("reports/paper/ADAPTIVE_TRIALS.json").read_text())
    assert recorded["policy_sha256"] == file_sha256(RELEASE / FILE)
    requests = []
    for key, bundle in policy_components(policy).items():
        path = component_path(RELEASE, bundle)
        item = policy["registry"][key]
        meta = read_metadata(path)
        validate_component(policy, key, meta)
        assert meta["sha256"] == file_sha256(path)
        with pytest.raises(ValueError, match="digest or feature schema"):
            validate_component(policy, key, {**meta, "feature_schema": "invalid"})
        if item["role"] == "decision":
            requests.append(ModelRequest(key, path, item["threshold"]))
    scan = scan_capture(capture(traffic), "sample.pcap", requests, policy=policy)
    actual = scan.flows["ensemble_score"].to_numpy()
    scores = {request.key: scan.batch.models[request.key].scores for request in requests}
    lengths = scan.flows["total_fwd_packets"] + scan.flows["total_backward_packets"]
    np.testing.assert_allclose(actual, score_policy(policy, scores, lengths.eq(1),
                                                  protocol=scan.flows["protocol"], packets=lengths))
    assert scan.summary["signatures"]["status"] == "disabled"
    assert scan.summary["ml_assessed_flows"] == len(scan.flows)
    assert scan.summary["decision_evidence"]["routes"] == {"all": len(scan.flows)}


def test_duplicate_artifact_and_unknown_branch_inputs_are_rejected(tmp_path):
    policy = load_policy(RELEASE, filename=FILE)
    ids = list(policy["registry"])
    policy["registry"][ids[1]]["sha256"] = policy["registry"][ids[0]]["sha256"]
    destination = tmp_path / FILE
    destination.write_text(json.dumps(policy))
    with pytest.raises(ValueError, match="Duplicate model artifact"):
        load_policy(tmp_path, filename=FILE)
    policy["branches"][0]["inputs"][0] = "unregistered"
    destination.write_text(json.dumps(policy))
    with pytest.raises(ValueError, match="Unknown or duplicate"):
        load_policy(tmp_path, filename=FILE)


def test_soft_linear_and_missing_component_scores():
    design = {"branches": [{"scope": "all", "method": "soft", "inputs": ["a", "b"], "weights": [.25, .75],
                            "calibrators": [{"method": "sigmoid", "slope": 1., "intercept": 0.},
                                            {"method": "isotonic", "x": [0, 1], "y": [.1, .9]}]}]}
    scores = {"a": np.array([.2, np.nan]), "b": np.array([.5, .9])}
    np.testing.assert_allclose(score_policy(design, scores, [False, False]), [.425, np.nan])
    design["branches"][0].update(method="linear", intercept=0., coefficients=[1., -1.])
    np.testing.assert_allclose(score_policy(design, scores, [False, False]), [.2, np.nan])
    assert np.isnan(score_policy(design, {"a": scores["a"]}, [False, False])).all()


def test_routing_keeps_unavailable_specialists_and_unsupported_protocols_unscored():
    design = {"branches": [{"scope": protocol + "-" + length, "method": "raw", "inputs": [length]}
                            for protocol in ("tcp", "udp") for length in ("singleton", "short", "long")]}
    metadata = {"protocol": ["udp", "TCP", 6, "icmp"], "packets": [1, 3, 5, 1]}
    singletons = [True, False, False, True]
    assert route_policy(design, singletons, **metadata).tolist() == ["udp-singleton", "tcp-short", "tcp-long", "unsupported"]
    values = {"singleton": np.array([.8, .7, .6, .5]), "long": np.array([.1, .2, .3, .4])}
    np.testing.assert_allclose(score_policy(design, values, singletons, **metadata), [.8, np.nan, .3, np.nan])


def test_metric_formatting_preserves_nonzero_errors():
    assert percent(57685 / 57686) == "99.998266%"
    assert percent(1 / 57686) == "0.001734%"
    assert percent(0) == "0.00%"
    assert percent(1) == "100.00%"
