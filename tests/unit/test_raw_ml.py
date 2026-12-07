import math

import dpkt
import numpy as np
from sklearn.linear_model import LogisticRegression

from network_forensics.extraction.enriched import payload_statistics
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.extraction.schema import ENRICHED_FEATURES, FEATURES
from network_forensics.inference.analysis import ModelRequest, analyze_models
from network_forensics.models.artifacts import save_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import make_pipeline
from tests.conftest import capture, packet


def test_enrichment_uses_body_after_handshake_and_has_causal_window():
    records = [
        (1.0, packet("192.0.2.1", "198.51.100.2", 1234, 80, flags=dpkt.tcp.TH_SYN)),
        (2.0, packet("192.0.2.1", "198.51.100.2", 1234, 80, b"AB")),
        (3.0, packet("192.0.2.1", "198.51.100.3", 2345, 53, b"AAAA", udp=True)),
        (65.0, packet("192.0.2.1", "198.51.100.4", 2345, 53, b"ABC", udp=True)),
    ]
    flow = PcapExtractor().extract(capture(records), enriched=True).flows
    legacy = PcapExtractor().extract(capture(records)).flows
    assert flow[list(FEATURES)].equals(legacy[list(FEATURES)])
    assert flow["first_payload_bytes"].tolist() == [0, 4, 3]
    assert flow["first_data_payload_bytes"].tolist() == [2, 4, 3]
    assert flow.loc[0, "first_data_payload_entropy"] == 1.0
    assert flow["payload_packet_count"].tolist() == [1, 1, 1]
    assert flow["source_flows_60s"].tolist() == [0, 1, 0]
    assert flow["source_peer_count_60s"].tolist() == [0, 1, 0]
    assert all(value not in ENRICHED_FEATURES for value in ("source_ip", "destination_port", "flow_id"))


def test_payload_summary_uses_only_the_bounded_statistics():
    assert payload_statistics(bytes(range(256)) + b"ABCD") == (8.0, 95 / 256, 1 / 256)
    assert payload_statistics(b"") == (0.0, 0.0, 0.0)


def test_raw_artifact_roundtrip_and_comparison(tmp_path, trusted_model, traffic):
    source = capture(traffic)
    template = PcapExtractor().extract(source, enriched=True).flows
    frame = model_features(template, "raw-pcap-v2")
    rng = np.random.default_rng(565)
    train = frame.sample(60, replace=True, random_state=565).reset_index(drop=True)
    train.loc[:, "first_payload_bytes"] = rng.integers(0, 100, len(train))
    pipeline = make_pipeline(LogisticRegression(), "logistic_regression").fit(train, np.tile((0, 1), 30))
    artifact = tmp_path / "raw.joblib"
    save_model(artifact, pipeline, model="logistic_regression", threshold=0.5, provenance={},
               protocol="raw-pcap", seed=565, validation={}, verified=True, feature_schema="raw-pcap-v2")
    result = analyze_models(source, "fixture.pcap", [
        ModelRequest("original", trusted_model), ModelRequest("updated", artifact),
    ])
    assert result.models["original"].summary["feature_schema"] == "legacy"
    assert result.models["updated"].summary["feature_schema"] == "raw-pcap-v2"
    assert all(math.isfinite(value) for value in result.models["updated"].scores)
    assert result.flows["flow_id"].tolist() == template["flow_id"].tolist()


def test_packet_and_anomaly_scores_stay_out_of_flow_votes(tmp_path, trusted_model, traffic):
    from network_forensics.models.anomaly import BenignIsolationForest

    records = [*traffic, (21.0, packet("192.0.2.9", "198.51.100.2", 3333, 53, b"single", udp=True))]
    source = capture(records)
    flows = PcapExtractor().extract(source, enriched=True).flows
    auxiliary = []
    for schema, kind, classifier in [
        ("singleton-packet", "supervised", LogisticRegression()),
        ("raw-pcap-v2", "anomaly", BenignIsolationForest(n_estimators=5, random_state=565)),
    ]:
        train = model_features(flows, schema).sample(30, replace=True, random_state=565)
        fitted = make_pipeline(classifier, "logistic_regression" if kind == "supervised" else "isolation_forest")
        fitted.fit(train, np.tile((0, 1), 15) if kind == "supervised" else None)
        path = tmp_path / f"{kind}.joblib"
        save_model(path, fitted, model=kind, threshold=0.5, provenance={}, protocol="test", seed=565,
                   validation={}, verified=True, feature_schema=schema, score_kind=kind)
        auxiliary.append(ModelRequest(kind, path))
    request = ModelRequest("baseline", trusted_model)
    baseline = analyze_models(source, "control.pcap", [request])
    augmented = analyze_models(source, "control.pcap", [request], auxiliary=auxiliary)
    assert baseline.agreement().equals(augmented.agreement())
    assert augmented.flows["packet_ml_score"].notna().tolist() == [False, False, True]
    assert augmented.flows["anomaly_rank"].between(0, 1).all()
    assert augmented.models["baseline"].summary["auxiliary"]["packet_ml_score"]["scored"] == 1


def test_grouped_search_keeps_capture_and_repeated_feature_groups_out_of_fitting():
    from scripts.train_raw_ml import cv_splits

    groups = np.repeat(list("ABCDE"), 4)
    target = np.tile([0, 1, 0, 1], 5)
    fingerprints = np.arange(len(target))
    fingerprints[::4] = 0
    cases = list(cv_splits(groups, target, fingerprints))
    assert len(cases) == 5
    for train, valid in cases:
        assert not set(groups[train]) & set(groups[valid])
        assert not set(fingerprints[train]) & set(fingerprints[valid])


def test_empty_evaluation_slice_has_zero_counts_and_undefined_rates():
    from network_forensics.evaluation.metrics import score_metrics

    metrics = score_metrics([], [], 0.5)
    assert metrics["n"] == metrics["tn"] == metrics["fp"] == metrics["fn"] == metrics["tp"] == 0
    assert metrics["accuracy"] is metrics["recall"] is metrics["fpr"] is None
