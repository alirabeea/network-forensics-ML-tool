"""Replay genuine inputs and evaluate the later, nonoverlapping Tuesday reference slice."""

import argparse
import json
from pathlib import Path

import pandas as pd

from network_forensics.data.acquire import CAPTURES, _fetch
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.inference.analysis import ModelRequest, analyze_models
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.preprocessing.schema import project_features

WIKI = "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/"
SAMPLES = {
    "wireshark-http.pcap": (WIKI + "http-chunked-gzip.pcap", "0a9df2fa7fc8bcda8d336b3ebbf1f6b215a55734721ffbe3ff67a4fa7a4dd703"),
    "wireshark-redirects.pcapng": (WIKI + "http_redirects.pcapng", "ff432a6b71d06cd20720f7763e584014edd0a43c3b55981c682d1b7640207abc"),
}


def run(raw, models, paper, fetch=False):
    raw.mkdir(parents=True, exist_ok=True)
    for filename, (url, digest) in SAMPLES.items():
        path = raw / filename
        if fetch and not path.is_file():
            _fetch(url, path, max_bytes=4 * 1024**2)
        if file_sha256(path) != digest:
            raise ValueError(f"Unexpected checksum for independent capture {filename}.")
    bundle = {p.parent.name + "/" + p.stem: (p, *load_model(p)) for p in sorted(models.glob("*/*.joblib"))}
    requests = [ModelRequest(key, row[0]) for key, row in bundle.items()]
    trial = json.loads((paper / "OPERATING_POINTS.json").read_text())["protocols"]
    captures = []
    for filename in (*SAMPLES, "Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
        path = raw / filename
        with path.open("rb") as source:
            batch = analyze_models(source, filename, requests, loader=lambda artifact: next(
                (pipeline, meta) for saved, pipeline, meta in bundle.values() if artifact == saved
            ))
        row = next(iter(batch.models.values())).summary
        if filename.endswith("-bounded.pcapng"):
            key = filename.removesuffix("-bounded.pcapng")
            if row["capture_sha256"] != CAPTURES[key][-1]:
                raise ValueError(f"CIC-IDS2017 capture checksum mismatch for {filename}.")
        captures.append({
            **{k: row[k] for k in (
                "filename", "format", "capture_sha256", "size_bytes", "packets", "flows", "unsupported_packets",
                "malformed_packets", "truncated_packets", "packet_protocols", "unsupported_reasons", "link_types",
                "capture_start", "capture_end",
            )},
            "source_url": SAMPLES.get(filename, (None, None))[0],
            "flags": {key: model.summary["suspicious"] for key, model in batch.models.items()},
            "disagreement": int(batch.agreement()["model_disagreement"].sum()),
        })
    report, _, paired = compare_reference(
        raw / "Tuesday-late-bounded.pcapng", raw / "GeneratedLabelledFlows.zip", "Tuesday", resolution="minute",
    )
    profiles, score_ranges = {}, {}
    for key, (_, pipeline, meta) in bundle.items():
        if "Tuesday" not in meta["dataset"]["excluded_capture_prefixes"]:
            raise ValueError(f"{key} was trained on the chosen raw capture day.")
        if report["reference_sha256"] not in meta["dataset"]["sha256"].values():
            raise ValueError(f"{key} used a different CIC reference archive.")
        model = trial[meta["protocol"]]["models"][meta["model"]]
        if model["artifact_sha256"] != meta["sha256"]:
            raise ValueError(f"The archived profile belongs to a different model than {key}.")
        profiles[key] = {name: None for name in model["profiles"]}
        if report["verified"]:
            y = paired["original_label"].ne("BENIGN").astype(int)
            scores = predict_scores(pipeline, project_features(paired))
            frame = pd.DataFrame({"label": paired["original_label"], "score": scores})
            score_ranges[key] = frame.groupby("label")["score"].agg(["min", "median", "max"]).to_dict("index")
            profiles[key] = {
                name: score_metrics(y, scores, entry["threshold"]) if entry is not None else None
                for name, entry in model["profiles"].items()
            }
    write_json(paper / "CAPTURE_FOLLOWUP.json", {
        "captures": captures, "paired_followup": {"comparison": report, "models": profiles, "score_ranges_by_label": score_ranges},
        "later_slice_provenance": json.loads((raw / "Tuesday-late-capture-provenance.json").read_text()),
    })
    for row in captures:
        print(f"{row['filename']}: {row['packets']:,} records, {row['flows']:,} flows, {row['disagreement']:,} disagreements")
    print(f"Later Tuesday reference: {report['paired_label_counts']}, parity verified: {report['verified']}")
    for key, model in profiles.items():
        if t := model["Validated default"]:
            print(f"{key}: TP {t['tp']} FP {t['fp']} FN {t['fn']} TN {t['tn']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw", type=Path, default=Path("data/raw"))
    p.add_argument("--models", type=Path, default=Path("models/release"))
    p.add_argument("--paper", type=Path, default=Path("reports/paper"))
    p.add_argument("--fetch-wireshark", action="store_true")
    args = p.parse_args()
    run(args.raw, args.models, args.paper, args.fetch_wireshark)
