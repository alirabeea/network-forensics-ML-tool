import numpy as np
import pandas as pd
import pytest
from sklearn.linear_model import LogisticRegression

from network_forensics.data.cicids import prepare
from network_forensics.extraction.schema import FEATURES
from network_forensics.models.training import make_pipeline
from network_forensics.preprocessing.schema import normalize_labels, project_features


def test_numeric_coercion_and_target_identifier_exclusion(artificial_features):
    sample, _ = artificial_features
    frame = sample.astype(object).assign(label="BENIGN", source_ip="192.0.2.4", target=0)
    frame.loc[0, FEATURES[0]] = -1
    frame.loc[1, FEATURES[0]] = np.inf
    frame.loc[2, FEATURES[0]] = -np.inf
    frame.loc[3, FEATURES[0]] = "bad"
    frame.loc[4, FEATURES[0]] = pd.NA
    frame = frame[frame.columns[::-1]].rename(columns={"flow_duration": " Flow Duration "})
    result = project_features(frame)
    assert list(result) == list(FEATURES)
    assert result[FEATURES[0]].head(5).isna().all()
    with pytest.raises(ValueError, match="Missing"):
        project_features(frame.drop(columns=" Flow Duration "))
    with pytest.raises(ValueError, match="Conflicting"):
        project_features(frame.assign(flow_duration=1))


def test_label_normalization_and_unknown_rejection():
    labels = pd.Series([" BENIGN ", "ftp-patator", "Web Attack � XSS", "Infilteration"])
    assert list(normalize_labels(labels)) == ["BENIGN", "FTP-Patator", "Web Attack - XSS", "Infiltration"]
    for value in (None, "WRONG_LABEL"):
        with pytest.raises(ValueError, match="Missing or unrecognized"):
            normalize_labels(pd.Series([value]))


def test_imputer_uses_training_rows_only(artificial_features):
    x, y = artificial_features
    tr, te = x.iloc[:50].copy(), x.iloc[50:].copy()
    tr.loc[tr.index[0], FEATURES[0]] = np.nan
    te[FEATURES[0]] = 10**8
    pipeline = make_pipeline(LogisticRegression(max_iter=200), "logistic_regression").fit(tr, y[:50])
    pipeline.predict_proba(te)
    assert pipeline.named_steps["impute"].statistics_[0] == pytest.approx(tr[FEATURES[0]].median())


def test_prepare_counts_and_deterministic_sample(tmp_path, artificial_features):
    frame, y = artificial_features
    data = frame.assign(Label=np.where(y, "PortScan", "BENIGN"), Protocol=6)
    data.loc[0, "Protocol"] = 1
    data.loc[1, "Label"] = None
    source = tmp_path / "Wednesday.csv"
    data.to_csv(source, index=False)
    (tmp_path / "Monday.csv").write_text("excluded")
    d1, p1 = prepare(tmp_path, limit=50)
    d2, p2 = prepare(tmp_path, limit=50)
    pd.testing.assert_frame_equal(d1, d2)
    assert p1 == p2
    assert p1["quality"]["excluded_non_tcp_udp"] == p1["quality"]["missing_label_rows"] == 1
    assert set(d1["target"]) == {0, 1}
    assert p1["excluded_files"] == ["Monday.csv"]
