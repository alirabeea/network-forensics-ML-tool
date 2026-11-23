"""Run validated local models on extracted, unlabeled network flows."""

from dataclasses import dataclass
from pathlib import Path
from time import perf_counter

import pandas as pd

from network_forensics.extraction.capture import CaptureError
from network_forensics.extraction.flows import Limits, PcapExtractor
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.preprocessing.schema import project_features


@dataclass
class Analysis:
    flows: pd.DataFrame
    summary: dict


def classify(flows, pipeline, threshold):
    if not 0 <= threshold <= 1:
        raise ValueError("Decision threshold must be between 0 and 1.")
    features = project_features(flows)
    if features.isna().all(axis=1).any():
        raise ValueError("At least one flow lacks every predictive feature. Review the source schema.")
    scores = predict_scores(pipeline, features)
    findings = flows.copy()
    findings["model_score"] = scores
    findings["prediction"] = (scores >= threshold).astype("int8")
    findings["classification"] = findings["prediction"].map({0: "Benign", 1: "Suspicious"})
    return findings


def analyze(source, filename, model, *, threshold=None, limits=Limits(), progress=None, loaded=None):
    pipeline, meta = loaded if loaded is not None else load_model(model)
    threshold = meta["threshold"] if threshold is None else threshold
    if not 0 <= threshold <= 1:
        raise ValueError("Decision threshold must be between 0 and 1.")
    extracted = PcapExtractor().extract(source, limits, progress)
    stats = extracted.stats
    if extracted.flows.empty:
        if stats.packets == 0:
            raise CaptureError("The capture contains no packet records. Select a capture with TCP or UDP traffic.")
        raise CaptureError(
            f"No supported TCP/UDP flows. Read {stats.packets:,} packets: "
            f"{stats.unsupported_packets:,} unsupported, {stats.malformed_packets:,} malformed, "
            f"{stats.truncated_packets:,} truncated. Check the link type or export a complete capture."
        )
    start = perf_counter()
    findings = classify(extracted.flows, pipeline, threshold)
    elapsed = perf_counter() - start
    suspicious = int(findings["prediction"].sum())
    summary = {
        "filename": Path(filename).name, "capture_sha256": extracted.capture_sha256,
        "extractor": meta["extractor"], "extractor_version": meta["extractor_version"],
        "model": meta["model"], "protocol": meta["protocol"], "model_sha256": meta["sha256"],
        "threshold": threshold, "flows": len(findings), "suspicious": suspicious,
        "benign": len(findings) - suspicious, "flagged_fraction": suspicious / len(findings),
        **stats.as_dict(), "inference_seconds": elapsed, "analysis_seconds": stats.extraction_seconds + elapsed,
        "extraction_flows_per_second": len(findings) / max(stats.extraction_seconds, 1e-9),
        "inference_flows_per_second": len(findings) / max(elapsed, 1e-9),
        "scope": "Unlabeled capture. Classifications are model predictions for investigator review.",
    }
    return Analysis(findings, summary)
