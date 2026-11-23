"""Evaluate a held-out raw capture against independently matched reference flows."""

from pathlib import Path
from time import perf_counter

import numpy as np

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.inference.analysis import classify
from network_forensics.models.artifacts import load_model


def evaluate_pcap(capture, archive, model, output, *, member_prefix, resolution, timezone, clock_shift_hours=0):
    pipeline, meta = load_model(model)
    excluded = {name.casefold() for name in meta["dataset"].get("excluded_capture_prefixes", [])}
    if member_prefix.casefold() not in excluded:
        raise ValueError("This capture reference was not explicitly excluded from model training.")
    report, flows, labeled = compare_reference(
        capture, archive, member_prefix, timezone, resolution=resolution, clock_shift_hours=clock_shift_hours,
    )
    if report["reference_sha256"] not in meta["dataset"]["sha256"].values():
        raise ValueError("The holdout reference archive does not match training provenance.")
    if not report["reference_files"] or not set(report["reference_files"]).issubset(meta["dataset"]["excluded_files"]):
        raise ValueError("A reference source was not excluded from model training.")
    started = perf_counter()
    predictions = classify(flows, pipeline, meta["threshold"])
    elapsed = perf_counter() - started
    matched = labeled[["flow_id", "original_label"]].merge(
        predictions, on="flow_id", validate="one_to_one",
    )
    target = matched["original_label"].ne("BENIGN").astype(int)
    matched["target"] = target
    selected = score_metrics(target, matched["model_score"], meta["threshold"]) if len(target) else None
    default = score_metrics(target, matched["model_score"], 0.5) if len(target) else None
    errors = matched.loc[matched["target"] != matched["prediction"]].copy()
    errors["error"] = np.where(errors["prediction"].eq(1), "false_positive", "false_negative")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    coverage = len(matched) / len(flows)
    verified = bool(report["verified"] and len(matched))
    result = {
        "capture": report["capture"], "protocol": meta["protocol"], "model": meta["model"],
        "status": ("verified_two_class" if target.nunique() == 2 else "verified_one_class") if verified else "reference_parity_unverified",
        "extracted_flows": len(flows), "matched_reference_flows": len(matched), "label_coverage": coverage,
        "classification_seconds": elapsed, "flows_per_second": len(flows) / max(elapsed, 1e-9),
        "test_selected": selected if verified else None, "test_default": default if verified else None,
        "paired_label_counts": report["paired_label_counts"], "comparison": report,
    }
    write_json(output / "evaluation.json", result)
    matched.to_parquet(output / "paired_scores.parquet", index=False)
    errors.to_csv(output / "errors.csv", index=False)
    return result
