"""Exercise the application scan contract and its Streamlit navigation."""

import io
import json
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from network_forensics.forensics import scan, signatures, suricata_config as sc
from network_forensics.inference.analysis import ModelRequest
from tests.conftest import capture

APP = Path(__file__).resolve().parents[2] / "app/main.py"
MODEL = Path("models/release/grouped/hist_gradient_boosting.joblib")


@pytest.fixture
def ready():
    return sc.Readiness(sc.Paths(), "test", "Ready", True, sc.Validation("test", 1, "rules", "yaml"))


@pytest.mark.parametrize("status", ["complete", "disabled", "unavailable", "failed"])
def test_scan_mode_controls_execution_and_exports(monkeypatch, traffic, ready, status):
    calls = []
    stages = []

    def engine(source, flows, **kwargs):
        calls.append(kwargs["capture_sha256"])
        if status == "failed":
            return {"status": "failed", "detail": "Simulated engine error", "alerts": []}
        flow = flows.iloc[0]
        return {"status": "complete", "alerts": [{
            "signature": "Synthetic signature fixture", "extracted_flow_id": flow["flow_id"], "pcap_cnt": 1,
        }]}

    monkeypatch.setattr(signatures, "run_signatures", engine)
    settings = sc.Readiness(sc.Paths(), "test", "Engine unavailable") if status == "unavailable" else ready
    requested = status != "disabled"
    request = ModelRequest("grouped/hist_gradient_boosting", MODEL, threshold=1.0)
    result = scan.scan_capture(capture(traffic), "sample.pcap", [request], mode="manual_any",
                               signatures=requested, signature_settings=settings,
                               stage=lambda name, detail: stages.append(name))
    executed = status in {"complete", "failed"}
    assert bool(calls) is executed
    assert ("Signature analysis" in stages) is executed
    summary = result.summary
    assert summary["scan_mode"] == ("Hybrid" if executed else "ML-only")
    assert summary["signatures"]["status"] == status
    assert summary["ml_flagged_flows"] == 0
    assert summary["signature_only"] == summary["flagged_flows"] == int(status == "complete")
    files = scan.export_scan(result)
    assert json.loads(files["summary.json"])["signatures"]["status"] == status
    assert len(pd.read_csv(io.BytesIO(files["findings.csv"]))) == int(status == "complete")
    assert bool(json.loads(files["signature_evidence.json"])["alerts"]) is (status == "complete")
    if status == "disabled":
        assert summary["unflagged"] == summary["assessed_flows"] == 2
        assert b"Signature detection was not performed" in files["report.html"]
        assert b"Synthetic signature fixture" not in files["report.html"]


def test_navigation_empty_states_and_research(monkeypatch):
    checks = []

    def resolve():
        checks.append(True)
        return sc.Readiness(sc.Paths(), "test", "Missing engine")

    monkeypatch.setattr(sc, "resolve", resolve)
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert app.button(key="nav_Scan").type == "button"
    assert app.session_state["scan_mode_preference"] is False
    assert app.toggle(key="signature_toggle").value is False
    assert not checks
    app.toggle(key="signature_toggle").set_value(True).run()
    assert any("Suricata unavailable" in item.value for item in app.warning)
    assert checks
    app.button(key="reset_settings").click().run()
    assert app.toggle(key="signature_toggle").value is False
    assert app.session_state["scan_mode_preference"] is False
    assert next(item for item in app.button if item.label == "Start ML-Only Scan").disabled
    app.button(key="nav_Results").click().run()
    assert app.button(key="nav_Results").proto.type == "primary"
    assert any(item.label == "Go to Scan" for item in app.button)
    app.button(key="nav_Reports").click().run()
    assert any("Scan a capture" in item.value for item in app.info)
    app.radio(key="report_collection").set_value("Evaluation reports").run()
    assert any(item.proto.label == "Download research paper" for item in app.get("download_button"))
    app.button(key="nav_Model Performance").click().run()
    app.selectbox(key="research_section").set_value("Model Performance").run()
    app.radio(key="performance_section").set_value("Confusion Matrices").run()
    assert app.get("plotly_chart")
    app.selectbox(key="research_section").set_value("Hyperparameter Optimization").run()
    assert any(item.label == "X-axis hyperparameter" for item in app.selectbox)
    app.radio(key="search_visual").set_value("Controlled sweep").run()
    assert any(item.label == "Swept hyperparameter" for item in app.selectbox)
    assert not app.exception
