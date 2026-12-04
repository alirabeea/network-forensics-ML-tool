import json
import os
from pathlib import Path

import pytest

from network_forensics.inference.analysis import ModelRequest, analyze_models


@pytest.mark.real_data
@pytest.mark.parametrize("filename", ["wireshark-http.pcap", "wireshark-redirects.pcapng", "Tuesday-late-bounded.pcapng"])
def test_followup_captures_replay_all_release_models(filename):
    if not os.environ.get("CS565_EXTRA_CAPTURES"):
        pytest.skip("Acquire the follow-up files and set CS565_EXTRA_CAPTURES=1.")
    root = Path(__file__).resolve().parents[2]
    expected = next(
        row for row in json.loads((root / "reports/paper/CAPTURE_FOLLOWUP.json").read_text())["captures"]
        if row["filename"] == filename
    )
    requests = [
        ModelRequest(f"grouped/{name}", root / f"models/release/grouped/{name}.joblib")
        for name in ("hist_gradient_boosting", "logistic_regression", "random_forest")
    ]
    with (root / "data/raw" / filename).open("rb") as source:
        result = analyze_models(source, filename, requests)
    assert len(result.flows) == expected["flows"]
    assert {key: model.summary["suspicious"] for key, model in result.models.items()} == expected["flags"]
    assert all(model.summary["capture_sha256"] == expected["capture_sha256"] for model in result.models.values())
    assert result.agreement()["model_disagreement"].sum() == expected["disagreement"]
