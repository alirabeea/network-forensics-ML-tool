import json
import os
from pathlib import Path

import pytest

from network_forensics.cli import main
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.extraction.capture import CaptureError
from network_forensics.forensics.report import export, report_html, wireshark_filter
from network_forensics.inference.analysis import analyze
from network_forensics.models.artifacts import load_model
from tests.conftest import capture


def test_pcap_to_exports_and_benign_only(capture_file, trusted_model, tmp_path):
    with capture_file.open("rb") as stream:
        result = analyze(stream, "<script>.pcap", trusted_model, threshold=1)
    assert result.summary["packets"] == 5 and result.summary["flows"] == 2
    assert result.summary["benign"] == 2 and result.summary["suspicious"] == 0
    assert set(result.flows["prediction"]) == {0}
    assert result.flows["model_score"].between(0, 1).all()
    assert "tcp.srcport" in wireshark_filter(result.flows.iloc[0])
    assert "frame.time_epoch" in wireshark_filter(result.flows.iloc[0])
    assert "&lt;script&gt;.pcap" in report_html(result)
    dest = tmp_path / "nested" / "export"
    export(result, dest)
    assert len((dest / "suspicious_flows.csv").read_text().splitlines()) == 1
    assert json.loads((dest / "summary.json").read_text())["benign"] == 2
    assert main(["export", "--analysis", str(dest), "--output", str(tmp_path / "restored")]) == 0
    assert (tmp_path / "restored" / "report.html").exists()
    assert main(["demo", "--capture", str(capture_file), "--model", str(trusted_model),
                 "--output", str(tmp_path / "cli")]) == 0


def test_missing_empty_incompatible_and_corrupt(capture_file, trusted_model, tmp_path):
    with pytest.raises(ValueError, match="Missing model"):
        load_model(tmp_path / "missing.joblib")
    with pytest.raises(CaptureError, match="no packet records"):
        analyze(capture([]), "empty.pcap", trusted_model)
    with pytest.raises(CaptureError, match="No supported"):
        analyze(capture([(0, b"invalid data")]), "malformed.pcap", trusted_model)
    sidecar = trusted_model.with_suffix(".json")
    original = json.loads(sidecar.read_text())
    for field, value, error in [
        ("artifact_version", 999, "artifact version"),
        ("extractor_version", "wrong", "incompatible"),
        ("features", [], "incompatible"),
        ("sha256", "wrong", "checksum"),
    ]:
        sidecar.write_text(json.dumps({**original, field: value}))
        with pytest.raises(ValueError, match=error):
            load_model(trusted_model)


@pytest.mark.real_data
@pytest.mark.parametrize("day,resolution", [("Monday", "second"), ("Tuesday", "minute")])
def test_genuine_cicids2017_capture(day, resolution):
    if not os.environ.get("CS565_REAL_TESTS"):
        pytest.skip("Enable with CS565_REAL_TESTS=1 after running acquire and train.")
    root = Path(__file__).resolve().parents[2]
    archive = root / "data/raw/GeneratedLabelledFlows.zip"
    path = root / f"data/raw/{day}-bounded.pcapng"
    model_root = root / "models/course"
    chosen = json.loads((model_root / "recommended.json").read_text())
    model = model_root / chosen["protocol"] / f"{chosen['model']}.joblib"
    report, flows, pairs = compare_reference(path, archive, day, resolution=resolution)
    assert report["verified"] and len(pairs) >= 100
    with path.open("rb") as stream:
        result = analyze(stream, path.name, model)
    assert len(result.flows) == len(flows)
    assert result.flows["prediction"].isin([0, 1]).all()
    if day == "Tuesday":
        assert "FTP-Patator" in set(pairs["original_label"])
