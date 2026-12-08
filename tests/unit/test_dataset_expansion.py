import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from network_forensics.data.cicids import file_sha256
from network_forensics.evaluation.discrimination import balanced_sample, capture_weights, development_point
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.models.artifacts import load_model
from tests.conftest import capture, packet

ROOT = Path(__file__).resolve().parents[2]


def test_capture_date_catches_publisher_alias(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from prepare_raw_ml import verify_capture_date

    url = "https://example.org/pcap/2019-07-03-15-15-47-capture.pcap"
    verify_capture_date(url, "2019-07-03T13:15:47+00:00")
    with pytest.raises(ValueError, match="identity mismatch"):
        verify_capture_date(url, "2018-07-20T15:31:24+00:00")


def test_streamed_parquet_matches_in_memory_across_timeout(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from stream_capture_features import export

    a, b = "192.0.2.1", "198.51.100.1"
    source = tmp_path / "timeout.pcap"
    source.write_bytes(capture([(1, packet(a, b, 4001, 443)), (122, packet(b, a, 443, 4001))]).getvalue())
    destination = tmp_path / "flows.parquet"
    details = export(source, destination, batch_size=1)
    with source.open("rb") as stream:
        expected = PcapExtractor().extract(stream).flows
    measured = pd.read_parquet(destination).sort_values("first_packet", ignore_index=True)
    pd.testing.assert_frame_equal(expected, measured, check_dtype=False)
    assert details["flows"] == 2
    assert details["capture_sha256"] == file_sha256(source)
    assert export(source, destination, batch_size=2) == details


def test_capture_weights_and_validation_constraints():
    target = np.array([0, 0, 0, 1, 1, 1, 1])
    source = np.array(["a", "a", "b", "a", "b", "b", "b"])
    weights = capture_weights(target, source)
    assert weights[[0, 1]].sum() == weights[2] == .5
    assert np.isclose(weights[[4, 5, 6]].sum(), weights[3])
    point = development_point(target, [.1, .2, .25, .75, .8, .9, 1], source)
    assert point["constraints_met"] and point["metrics"]["mcc"] == 1
    tie = development_point(target, np.full(len(target), .5), source)
    assert not tie["constraints_met"]
    assert tie["metrics"]["balanced_accuracy"] == .5
    selection = balanced_sample(target, 565)
    assert (target[selection] == 1).sum() == (target[selection] == 0).sum() == 3


def test_published_counts_and_bundle_integrity():
    report = json.loads((ROOT / "reports/paper/DATASET_EXPANSION.json").read_text())
    cic = report["cic"]
    assert cic["original_rows"] == sum(item["quality"]["original_rows"] for item in cic["files"])
    assert cic["retained"] == cic["eligible"] - cic["duplicates"] - cic["conflicting_label_rows"]
    assert report["cic_fit"]["training"] + report["cic_fit"]["test"] + report["cic_fit"]["excluded_diagnostic_near_rows"] == cic["retained"]
    raw = report["raw"]
    counts = raw["provenance"]["expanded_counts"]
    assert counts["available"] - counts["exact_duplicates"] - counts["conflicting_label_rows"] - counts["capped"] == raw["training"]["rows"]
    assert report["integrity"]["label_disagreements"] < report["integrity"]["shared_flow_identifiers"]
    assert report["signatures_enabled"] is False
    for directory, models in (("expanded-cic", report["cic_models"]), ("capture-balanced", raw["models"])):
        for key, info in models.items():
            filename = ROOT / "models/research" / directory / f"{key}.joblib"
            _, metadata = load_model(filename)
            assert metadata["sha256"] == info["sha256"]
