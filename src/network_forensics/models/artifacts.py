"""Save and validate trusted local model bundles."""

from datetime import UTC, datetime
from pathlib import Path
import json
import math
import platform
import pickle

import joblib
import numpy as np
import pandas as pd
import sklearn

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.extraction.schema import (
    EXTRACTOR, EXTRACTOR_VERSION, FEATURE_SCHEMAS, PREPROCESSING_VERSION, feature_schema_hash,
)

ARTIFACT_VERSION = 1


def save_model(path, pipeline, *, model, threshold, provenance, protocol, seed, validation, verified,
               feature_schema="legacy", score_kind="supervised"):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, path, compress=3)
    metadata = {
        "artifact_version": ARTIFACT_VERSION, "model": model, "protocol": protocol,
        "trained_utc": datetime.now(UTC).isoformat(), "threshold": threshold,
        "seed": seed, "extractor": EXTRACTOR, "extractor_version": EXTRACTOR_VERSION,
        "features": list(FEATURE_SCHEMAS[feature_schema]), "schema_hash": feature_schema_hash(feature_schema),
        "preprocessing_version": PREPROCESSING_VERSION, "capture_compatible": verified,
        "dataset": provenance, "validation": validation,
        "hyperparameters": pipeline.named_steps["classifier"].get_params(),
        "software": {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                     "numpy": np.__version__, "pandas": pd.__version__, "joblib": joblib.__version__},
        "sha256": file_sha256(path),
    }
    if feature_schema != "legacy":
        metadata["feature_schema"] = feature_schema
    if score_kind != "supervised":
        metadata["score_kind"] = score_kind
    write_json(path.with_suffix(".json"), metadata)
    return metadata


def read_metadata(path, *, capture=True):
    path = Path(path)
    if not path.is_file() or not path.with_suffix(".json").is_file():
        raise ValueError(f"Missing model or metadata for {path.name}. Train models and select a trusted local artifact.")
    try:
        meta = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid metadata for {path.name}. Restore the model and its JSON sidecar.") from exc
    if not isinstance(meta, dict) or meta.get("artifact_version") != ARTIFACT_VERSION:
        raise ValueError("Unsupported model artifact version. Retrain with this project version.")
    schema = meta.get("feature_schema", "legacy")
    if not isinstance(schema, str) or schema not in FEATURE_SCHEMAS:
        raise ValueError("Unknown model feature schema.")
    if meta.get("score_kind", "supervised") not in ("supervised", "anomaly"):
        raise ValueError("Unsupported model score kind.")
    expected = {
        "extractor": EXTRACTOR, "extractor_version": EXTRACTOR_VERSION,
        "features": list(FEATURE_SCHEMAS[schema]), "schema_hash": feature_schema_hash(schema),
        "preprocessing_version": PREPROCESSING_VERSION,
    }
    if any(meta.get(key) != value for key, value in expected.items()):
        raise ValueError("Model schema, preprocessing version, or extractor version is incompatible. Retrain the model.")
    if capture and meta.get("capture_compatible") is not True:
        raise ValueError("Model has no verified PCAP compatibility. Run verify-schema and retrain.")
    software = meta.get("software")
    if not isinstance(software, dict) or software.get("scikit_learn") != sklearn.__version__:
        raise ValueError(f"Model scikit-learn version differs from {sklearn.__version__}. Match the sidecar version or retrain.")
    threshold = meta.get("threshold")
    if not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Model metadata contains an invalid threshold.")
    return meta


def load_model(path, *, capture=True):
    """Only call on artifacts created by the team or an equivalent trusted source."""
    path = Path(path)
    meta = read_metadata(path, capture=capture)
    if file_sha256(path) != meta.get("sha256"):
        raise ValueError("Model checksum failed. Restore the matching local model bundle or retrain.")
    try:
        pipeline = joblib.load(path)
    except (EOFError, ImportError, OSError, AttributeError, KeyError, ValueError, TypeError, pickle.UnpicklingError) as exc:
        raise ValueError(f"Could not load {path.name}. Restore it or retrain.") from exc
    if list(getattr(pipeline, "feature_names_in_", ())) != meta["features"]:
        raise ValueError("Serialized model feature order is incompatible.")
    if meta.get("score_kind") == "anomaly":
        from network_forensics.models.anomaly import BenignIsolationForest

        if not isinstance(pipeline.named_steps.get("classifier"), BenignIsolationForest):
            raise ValueError("Serialized model is incompatible with anomaly scoring.")
    elif list(getattr(pipeline, "classes_", ())) != [0, 1]:
        raise ValueError("Serialized model feature order or class orientation is incompatible.")
    return pipeline, meta


def predict_scores(pipeline, features):
    scores = pipeline.predict_proba(features)[:, 1]
    if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
        raise ValueError("Model produced invalid scores. Check the artifact and feature schema.")
    return scores
