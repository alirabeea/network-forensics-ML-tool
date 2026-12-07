"""Replay frozen models on diagnostic captures and paired CIC-IDS2017 reference flows."""

import argparse
from pathlib import Path

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features
from train_raw_ml import singleton, summarize, timed_scores


def diagnostic(path, models_dir):
    with path.open("rb") as stream:
        extracted = PcapExtractor().extract(stream, enriched=True)
    flows = extracted.flows
    models = {}
    for bundle in sorted(models_dir.glob("*/*.joblib")):
        model, info = load_model(bundle)
        schema = info.get("feature_schema", "legacy")
        sample = flows.loc[singleton(flows)] if schema == "singleton-packet" else flows
        if sample.empty:
            continue
        features = model_features(sample, schema)
        if info.get("score_kind") == "anomaly":
            scores, elapsed = model.score_samples(features), None
        else:
            scores, elapsed = timed_scores(model, features)
        flagged = scores >= info["threshold"]
        models[f"{info['protocol']}/{info['model']}"] = {
            "threshold": info["threshold"], "flagged": int(flagged.sum()), "max_score": float(scores.max()),
            "score_kind": info.get("score_kind", "supervised"), "scored": len(sample),
            "inference_seconds": elapsed,
            "flow_scores": [{"flow": flow_id, "score": float(score), "flagged": bool(flag)}
                            for flow_id, score, flag in zip(sample["flow_id"], scores, flagged, strict=True)],
        }
    return {"capture": path.name, "sha256": extracted.capture_sha256, "packets": extracted.stats.packets,
            "flows": len(flows), "models": models}


def cic_replay(path, archive, name, paths):
    prefix = "Tuesday" if name.startswith("Tuesday") else "Monday"
    report, found, paired = compare_reference(path, archive, prefix, resolution="minute" if prefix == "Tuesday" else "second",
                                              enriched=True)
    if not report["verified"]:
        raise ValueError(f"Independent CIC-IDS2017 structural pairing did not validate: {name}")
    labeled = found.merge(paired[["flow_id", "original_label"]], on="flow_id", validate="one_to_one")
    labeled["target"] = labeled["original_label"].ne("BENIGN").astype(int)
    labeled["detail"] = labeled["original_label"]
    labeled["capture"] = name
    models = {}
    for model_path in paths:
        model, meta = load_model(model_path)
        schema = meta.get("feature_schema", "legacy")
        if schema == "singleton-packet" or meta.get("score_kind") == "anomaly":
            continue
        scores, elapsed = timed_scores(model, model_features(labeled, schema))
        models[f"{model_path.parent.name}/{model_path.stem}"] = {
            "matched": len(labeled), "flows": len(found), "inference_seconds": elapsed,
            **summarize(labeled, scores, meta["threshold"]),
        }
    return models


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path, default=Path("models/release"))
    parser.add_argument("--output", type=Path, default=Path("results/experiments/raw-ml/replays.json"))
    parser.add_argument("--capture", type=Path, action="append", default=[])
    parser.add_argument("--cic-filenames", action="store_true")
    args = parser.parse_args()
    result = {"diagnostics": [diagnostic(path, args.models) for path in args.capture], "cic": {}}
    if args.cic_filenames:
        source = Path("data/raw")
        for filename in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
            result["cic"][filename] = cic_replay(
                source / filename, source / "GeneratedLabelledFlows.zip", filename,
                sorted(args.models.glob("*/*.joblib")),
            )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, result)


if __name__ == "__main__":
    main()
