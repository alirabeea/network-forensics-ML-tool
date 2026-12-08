"""Run trusted, schema-checked models on shared, unlabeled capture features."""

from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd

from network_forensics.extraction.capture import CaptureError
from network_forensics.extraction.flows import Limits, PcapExtractor
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.models.raw_features import model_features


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
    capture: dict = field(default_factory=dict)
    issues: dict = field(default_factory=dict)
    auxiliary_scores: dict[str, np.ndarray] = field(default_factory=dict)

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


def _features(flows, schema="legacy"):
    features = model_features(flows, schema)
    if features.isna().all(axis=1).any():
        raise ValueError("At least one flow lacks every predictive feature. Review the source schema.")
    return features


def _validate_threshold(threshold):
    if not 0 <= threshold <= 1:
        raise ValueError("Decision threshold must be between 0 and 1.")


def classify(flows, pipeline, threshold, *, schema="legacy"):
    _validate_threshold(threshold)
    scores = predict_scores(pipeline, _features(flows, schema))
    return _classified_frame(flows, scores, (scores >= threshold).astype("int8"))


def _auxiliary_results(flows, features, models):
    results = {}
    for pipeline, meta, _ in models:
        started = perf_counter()
        schema = meta["feature_schema"]
        anomaly = meta.get("score_kind") == "anomaly"
        eligible = pd.Series(True, index=flows.index) if anomaly else (
            flows["total_fwd_packets"] + flows["total_backward_packets"]
        ).eq(1)
        name = "anomaly_rank" if anomaly else "packet_ml_score"
        decision = "anomaly_review" if anomaly else "packet_ml_flag"
        flows[name] = np.nan
        flows[decision] = pd.Series(pd.NA, index=flows.index, dtype="boolean")
        if eligible.any():
            data = features[schema].loc[eligible]
            scores = pipeline.score_samples(data) if anomaly else predict_scores(pipeline, data)
            if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
                raise ValueError(f"{meta['model']} returned invalid scores.")
            flows.loc[eligible, name] = scores
            flows.loc[eligible, decision] = scores >= meta["threshold"]
        results[name] = {"model": meta["model"], "threshold": meta["threshold"], "scored": int(eligible.sum()),
                         "flagged_for_review": int(flows[decision].sum()), "seconds": perf_counter() - started}
    return results


def analyze_models(source, filename, requests, *, limits=Limits(), progress=None, stage=None,
                   loader=load_model, signatures=False, auxiliary=(), allow_partial=False, signature_settings=None):
    requests = tuple(requests)
    if not (0 if allow_partial else 1) <= len(requests) <= 8 or len({request.key for request in requests}) != len(requests):
        raise ValueError("Choose between one and eight distinct models for flow inference.")
    begin = perf_counter()
    issues = {}

    def load(request):
        if stage:
            stage("Loading model", request.key)
        load_start = perf_counter()
        try:
            pipeline, meta = loader(request.path)
            return pipeline, meta, perf_counter() - load_start
        except (ValueError, OSError) as error:
            if not allow_partial:
                raise
            issues[request.key] = str(error)
            return None

    loaded_models = {request.key: item for request in requests if (item := load(request)) is not None}
    extras = {request.key: item for request in auxiliary if (item := load(request)) is not None}
    extra = list(extras.values())
    for _, meta, _ in loaded_models.values():
        if meta.get("feature_schema") == "singleton-packet" or meta.get("score_kind") == "anomaly":
            raise ValueError("Select a flow classifier for primary inference. Packet scores and anomaly ranks are optional evidence.")
    descriptors = [(meta.get("feature_schema"), meta.get("score_kind", "supervised")) for _, meta, _ in extra]
    if len(set(descriptors)) != len(descriptors) or any(
        descriptor not in {("singleton-packet", "supervised"), ("raw-pcap-v2", "anomaly")} for descriptor in descriptors
    ):
        raise ValueError("Choose distinct trained singleton-packet and anomaly research models.")
    schemas = {meta.get("feature_schema", "legacy") for _, meta, _ in (*loaded_models.values(), *extra)}
    extracted = PcapExtractor().extract(source, limits, progress, stage=stage, enriched=bool(schemas - {"legacy"}))
    stats = extracted.stats
    if stats.packets == 0:
        raise CaptureError("The capture contains no packet records. Select a capture with TCP or UDP traffic.")
    if extracted.flows.empty and not signatures and not allow_partial:
        reasons = ", ".join(f"{kind}: {count:,}" for kind, count in stats.unsupported_reasons.items())
        raise CaptureError(
            f"No supported TCP/UDP flows. Read {stats.packets:,} packets: "
            f"{stats.unsupported_packets:,} unsupported, {stats.malformed_packets:,} malformed, "
            f"{stats.truncated_packets:,} truncated. {reasons or 'Check the capture or export a complete copy.'}"
        )
    features = {schema: _features(extracted.flows, schema) for schema in schemas}
    auxiliary_results = {}
    auxiliary_scores = {}
    for key, model in extras.items():
        try:
            result = _auxiliary_results(extracted.flows, features, [model])
            auxiliary_results.update(result)
            column = next(iter(result))
            auxiliary_scores[key] = extracted.flows[column].to_numpy(copy=True)
        except (ValueError, OSError, FloatingPointError) as error:
            if not allow_partial:
                raise
            issues[key] = str(error)
    models = {}
    capture = {"filename": Path(filename).name, "capture_sha256": extracted.capture_sha256, **stats.as_dict(),
               "auxiliary": auxiliary_results}
    for request in requests:
        if request.key not in loaded_models:
            continue
        pipeline, meta, load_elapsed = loaded_models[request.key]
        schema = meta.get("feature_schema", "legacy")
        threshold = meta["threshold"] if request.threshold is None else request.threshold
        _validate_threshold(threshold)
        if stage:
            stage("Running inference", request.key)
        start = perf_counter()
        try:
            scores = predict_scores(pipeline, features[schema]) if len(extracted.flows) else np.array([], dtype=float)
        except (ValueError, OSError, FloatingPointError) as error:
            if not allow_partial:
                raise
            issues[request.key] = str(error)
            continue
        elapsed = perf_counter() - start
        flags = (scores >= threshold).astype("int8")
        suspicious = int(flags.sum())
        models[request.key] = ModelResult(scores, flags, {
            "filename": Path(filename).name, "capture_sha256": extracted.capture_sha256,
            "extractor": meta["extractor"], "extractor_version": meta["extractor_version"],
            "feature_schema": schema, "features": meta["features"],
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
        if auxiliary_results:
            models[request.key].summary["auxiliary"] = auxiliary_results
    signature_result = None
    if signatures:
        from network_forensics.forensics.signatures import run_signatures

        if stage:
            stage("Signature analysis", "Suricata")
        signature_result = run_signatures(source, extracted.flows, capture_sha256=extracted.capture_sha256,
                                          settings=signature_settings)
    if stage:
        stage("Preparing results", f"{len(extracted.flows):,} flows · {len(models)} model(s)")
    return CaptureAnalysis(extracted.flows, models, perf_counter() - begin, signature_result,
                           capture, issues, auxiliary_scores)


def analyze(source, filename, model, *, threshold=None, limits=Limits(), progress=None, loaded=None, signatures=False):
    request = ModelRequest("selected", Path(model), threshold, "Validated default" if threshold is None else "Custom")
    loader = load_model if loaded is None else lambda _: loaded
    batch = analyze_models(source, filename, [request], limits=limits, progress=progress, loader=loader, signatures=signatures)
    return batch.for_model("selected")
