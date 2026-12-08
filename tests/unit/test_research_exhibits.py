from pathlib import Path
from xml.etree import ElementTree

import pytest

from app import research_evidence as evidence, research_panels as p
from app.research_workspace import OPTIONS, frame, rows_csv

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "reports" / "paper"


@pytest.fixture(scope="module")
def research():
    return evidence.load(PAPER, ROOT / "models" / "release")


def test_held_out_panels_use_explicit_cohorts_and_current_hash(research):
    for key in evidence.COHORTS:
        cohort = research.cohort(key)
        for row in cohort.rows():
            assert row["cohort_id"] == key
            assert row["benign_support"] == row["fp"] + row["tn"]
            assert row["malicious_support"] == row["tp"] + row["fn"]
            assert row["artifact"] and row["source"].endswith(".json")
    recent = research.cohort("adaptive-reserved")
    assert recent.models[evidence.RELEASE]["fn"] == 1
    assert recent.models[evidence.ADAPTIVE]["fn"] == 5
    assert recent.artifacts[evidence.RELEASE] == research.policy_sha256
    with pytest.raises(KeyError):
        research.cohort("fresh_capture")


def test_all_presets_themes_and_selectable_variants_render(research):
    for key in p.PANELS:
        options = OPTIONS[key][1] if key in OPTIONS else (None,)
        for variant in options:
            for theme in ("Light", "Dark"):
                sketch = p.exhibit(research,key,theme,variant=variant)
                root = ElementTree.fromstring(sketch.svg)
                assert root.get("viewBox") == "0 0 1920 1080"
                assert root.get("role") == "img"
                assert sketch.rows and sketch.sources
                assert "<script" not in sketch.svg
    norm = p.exhibit(research, "confusion", normalized=True)
    assert "Predicted malicious" in norm.svg and "Actual benign" in norm.svg


def test_export_format_and_near_zero_metric_precision(research):
    assert evidence.rate(1/57_686) == "0.001734%"
    assert evidence.rate(57_685/57_686) == "99.998266%"
    payload = p.exhibit(research,"performance",variant="adaptive-reserved")
    exported = rows_csv(payload.rows)
    assert "adaptive-reserved" in exported
    assert "benign_support,malicious_support,model,artifact,source" in exported.splitlines()[0]
    canvas = frame(payload.svg,"cs565-performance")
    assert "canvas.width = 1920" in canvas and "canvas.height = 1080" in canvas
    assert canvas.count('id="exhibit"') == 1
