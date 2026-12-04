"""Run trusted, schema-checked models on shared, unlabeled capture features."""

from dataclasses import dataclass
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd

from network_forensics.extraction.capture import CaptureError
from network_forensics.extraction.flows import Limits, PcapExtractor
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.preprocessing.schema import project_features


@dataclass
class Analysis:
    flows: pd.DataFrame
    summary: dict
    signatures: dict | None = None


@dataclass(frozen=True)
class ModelRequest:
    key: str
    path: Path
    threshold: float | None = None
    profile: str = "Validated default"


@dataclass
class ModelResult:
    scores: np.ndarray
    flags: np.ndarray
    summary: dict


@dataclass
class CaptureAnalysis:
    flows: pd.DataFrame
    models: dict[str, ModelResult]
    elapsed_seconds: float
    signatures: dict | None = None

    def for_model(self, key):
        result = self.models[key]
        return Analysis(_classified_frame(self.flows, result.scores, result.flags), result.summary, self.signatures)

    def agreement(self):
        votes = np.count_nonzero(np.stack([result.flags for result in self.models.values()]), axis=0)
        total = len(self.models)
        return pd.DataFrame({
            "flag_count": votes, "flagged_by_any": votes > 0, "flagged_by_all": votes == total,
            "model_disagreement": (votes > 0) & (votes < total),
        }, index=self.flows.index)


def _classified_frame(flows, scores, flags):
    return flows.assign(
        model_score=scores, prediction=flags,
        classification=np.where(flags, "Suspicious", "Benign"),
    )


def _features(flows):
    features = project_features(flows)
    if features.isna().all(axis=1).any():
        raise ValueError("At least one flow lacks every predictive feature. Review the source schema.")
    return features


def _validate_threshold(threshold):
    if not 0 <= threshold <= 1:
        raise ValueError("Decision threshold must be between 0 and 1.")


def classify(flows, pipeline, threshold):
    _validate_threshold(threshold)
    scores = predict_scores(pipeline, _features(flows))
    return _classified_frame(flows, scores, (scores >= threshold).astype("int8"))


def analyze_models(source, filename, requests, *, limits=Limits(), progress=None, stage=None, loader=load_model, signatures=False):
    requests = tuple(requests)
    if not 1 <= len(requests) <= 6 or len({request.key for request in requests}) != len(requests):
        raise ValueError("Choose between one and six distinct models.")
    begin = perf_counter()
    extracted = PcapExtractor().extract(source, limits, progress, stage=stage)
    stats = extracted.stats
    if stats.packets == 0:
        raise CaptureError("The capture contains no packet records. Select a capture with TCP or UDP traffic.")
    if extracted.flows.empty and not signatures:
        reasons = ", ".join(f"{kind}: {count:,}" for kind, count in stats.unsupported_reasons.items())
        raise CaptureError(
            f"No supported TCP/UDP flows. Read {stats.packets:,} packets: "
            f"{stats.unsupported_packets:,} unsupported, {stats.malformed_packets:,} malformed, "
            f"{stats.truncated_packets:,} truncated. {reasons or 'Check the capture or export a complete copy.'}"
        )
    features = _features(extracted.flows)
    models = {}
    for request in requests:
        if stage:
            stage("Loading model", request.key)
        load_start = perf_counter()
        pipeline, meta = loader(request.path)
        load_elapsed = perf_counter() - load_start
        threshold = meta["threshold"] if request.threshold is None else request.threshold
        _validate_threshold(threshold)
        if stage:
            stage("Running inference", request.key)
        start = perf_counter()
        scores = predict_scores(pipeline, features) if len(features) else np.array([], dtype=float)
        elapsed = perf_counter() - start
        flags = (scores >= threshold).astype("int8")
        suspicious = int(flags.sum())
        models[request.key] = ModelResult(scores, flags, {
            "filename": Path(filename).name, "capture_sha256": extracted.capture_sha256,
            "extractor": meta["extractor"], "extractor_version": meta["extractor_version"],
            "model": meta["model"], "protocol": meta["protocol"], "model_sha256": meta["sha256"],
            "threshold": threshold, "threshold_profile": request.profile,
            "flows": len(flags), "suspicious": suspicious, "benign": len(flags) - suspicious,
            "flagged_fraction": suspicious / len(flags) if len(flags) else 0.0, **stats.as_dict(),
            "model_load_seconds": load_elapsed, "inference_seconds": elapsed,
            "analysis_seconds": stats.extraction_seconds + load_elapsed + elapsed,
            "extraction_flows_per_second": len(flags) / max(stats.extraction_seconds, 1e-9),
            "inference_flows_per_second": len(flags) / max(elapsed, 1e-9),
            "scope": "Unlabeled capture. Classifications are model predictions for investigator review.",
        })
    signature_result = None
    if signatures:
        from network_forensics.forensics.signatures import run_signatures

        if stage:
            stage("Signature analysis", "Suricata")
        signature_result = run_signatures(source, extracted.flows, capture_sha256=extracted.capture_sha256)
    if stage:
        stage("Preparing results", f"{len(extracted.flows):,} flows · {len(models)} model(s)")
    return CaptureAnalysis(extracted.flows, models, perf_counter() - begin, signature_result)


def analyze(source, filename, model, *, threshold=None, limits=Limits(), progress=None, loaded=None, signatures=False):
    request = ModelRequest("selected", Path(model), threshold, "Validated default" if threshold is None else "Custom")
    loader = load_model if loaded is None else lambda _: loaded
    batch = analyze_models(source, filename, [request], limits=limits, progress=progress, loader=loader, signatures=signatures)
    return batch.for_model("selected")
