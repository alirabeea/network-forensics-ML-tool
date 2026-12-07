"""Evaluate frozen models against expert-labeled IoT-23 Zeek connection records."""

import argparse
from decimal import Decimal
from pathlib import Path
from time import perf_counter

import pandas as pd

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.forensics.signatures import run_signatures
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.preprocessing.schema import project_features

IDENTITY = ["source_ip", "source_port", "destination_ip", "destination_port", "protocol", "start_us"]
STRUCTURE = ["total_fwd_packets", "total_backward_packets"]


def micros(text):
    return int(round(Decimal(text) * 1_000_000))


def reference_rows(path, *, benign_recording=False):
    records = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            if line.startswith("#fields"):
                names = line.removeprefix("#fields\t").rstrip("\n").replace("   ", "\t").split()
            if line.startswith("#") or not line.strip():
                continue
            fields = line.rstrip("\n").replace("   ", "\t").split("\t")
            row = dict(zip(names, fields, strict=True))
            if row["proto"] not in {"tcp", "udp"} or row["orig_pkts"] == "-" or row["resp_pkts"] == "-":
                continue
            forward, backward = int(row["orig_pkts"]), int(row["resp_pkts"])
            if row["duration"] == "-" and forward + backward != 1:
                continue
            duration = 0 if row["duration"] == "-" else micros(row["duration"])
            identity = [row["id.orig_h"], int(row["id.orig_p"]), row["id.resp_h"], int(row["id.resp_p"]),
                        row["proto"].upper(), micros(row["ts"])]
            label = row.get("label", "Benign" if benign_recording else None)
            records.append([*identity, forward, backward, duration, label, row.get("detailed-label", "-")])
    return pd.DataFrame(records, columns=[*IDENTITY, *STRUCTURE, "reference_duration", "label", "detail"])


def match_reference(flows, reference):
    matched = flows.drop_duplicates(IDENTITY, keep=False).merge(
        reference.drop_duplicates(IDENTITY, keep=False), on=IDENTITY, suffixes=("", "_reference"),
        validate="one_to_one",
    )
    keep = matched["label"].isin(["Benign", "Malicious"])
    for name in STRUCTURE:
        keep &= matched[name].eq(matched[f"{name}_reference"])
    keep &= matched["flow_duration"].sub(matched["reference_duration"]).abs().le(1)
    return matched.loc[keep].reset_index(drop=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model", type=Path, action="append", required=True)
    parser.add_argument("--signatures", action="store_true")
    args = parser.parse_args()
    with args.capture.open("rb") as capture:
        extracted = PcapExtractor().extract(capture)
        signatures = None
        if args.signatures:
            signatures = run_signatures(capture, extracted.flows, capture_sha256=extracted.capture_sha256)
    reference = reference_rows(args.labels)
    flows = extracted.flows
    # Exact directional key and microsecond start must be unique on both sides.
    matched = match_reference(flows, reference)
    if matched.empty:
        raise ValueError("No unambiguous structurally matched expert-labeled TCP/UDP flows.")
    target = matched["label"].eq("Malicious").to_numpy(dtype=int)
    features = project_features(matched)
    result = {
        "capture_sha256": extracted.capture_sha256, "labels_sha256": file_sha256(args.labels),
        "capture_stats": extracted.stats.as_dict(), "flows": len(flows), "matched": len(matched),
        "coverage": len(matched) / len(flows), "eligible_reference_rows": len(reference), "models": {},
    }
    for path in args.model:
        model, meta = load_model(path)
        start = perf_counter()
        scores = predict_scores(model, features)
        result["models"][f"{meta['protocol']}/{meta['model']}"] = {
            "sha256": meta["sha256"], "inference_seconds": perf_counter() - start,
            "metrics": score_metrics(target, scores, meta["threshold"]),
            "by_category": {
                str(label): score_metrics(target[indices], scores[indices], meta["threshold"])
                for label, indices in matched.groupby(["label", "detail"]).indices.items()
            },
        }
        if signatures and signatures["status"] == "complete":
            ids = {alert["extracted_flow_id"] for alert in signatures["alerts"]}
            flagged = matched["flow_id"].isin(ids).to_numpy()
            combined = flagged | (scores >= meta["threshold"])
            result["signature_flow_metrics"] = score_metrics(target, flagged, 0.5)
            result["models"][f"{meta['protocol']}/{meta['model']}"]["combined_flow_metrics"] = score_metrics(target, combined, 0.5)
    if signatures:
        result["signatures"] = {key: value for key, value in signatures.items() if key != "alerts"}
        result["signatures"]["alert_count"] = len(signatures["alerts"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, result)


if __name__ == "__main__":
    main()
