"""Reproducibly load original CIC-IDS2017 CSVs or their ZIP archive."""

from collections import Counter
import csv
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import numpy as np
import pandas as pd

from network_forensics.extraction.schema import FEATURES, SCHEMA_HASH
from network_forensics.preprocessing.schema import normalize_labels, normalized_column, project_features

OFFICIAL_SOURCE = "https://www.unb.ca/cic/datasets/ids-2017.html"
MIRROR = "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/811c007f08d693a8a8b4226c197c138391806ce6"
METADATA = ("source_ip", "destination_ip", "source_port", "destination_port", "protocol", "timestamp", "flow_id")
REQUIRED_METADATA = (*METADATA, "label")


def file_sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, content):
    Path(path).write_text(json.dumps(content, indent=2, allow_nan=False) + "\n", encoding="utf-8")


@contextmanager
def sources(path):
    path = Path(path)
    if path.is_file() and path.suffix.lower() == ".zip":
        with ZipFile(path) as archive:
            names = sorted(name for name in archive.namelist() if name.lower().endswith(".csv"))
            basenames = [PurePosixPath(name).name for name in names]
            if len(set(basenames)) != len(basenames):
                raise ValueError("Archive contains duplicate CSV basenames.")
            yield [(PurePosixPath(name).name, lambda n=name: archive.open(n)) for name in names]
    elif path.is_dir():
        names = sorted(path.rglob("*.csv"))
        if len({name.name for name in names}) != len(names):
            raise ValueError("Dataset folder contains duplicate CSV basenames.")
        yield [(name.name, lambda p=name: p.open("rb")) for name in names]
    elif path.is_file() and path.suffix.lower() == ".csv":
        yield [(path.name, lambda: path.open("rb"))]
    else:
        raise ValueError(f"Dataset path does not contain original CSVs or a ZIP: {path}")


def read_chunks(source, chunksize=75_000):
    allowed = set(FEATURES) | set(REQUIRED_METADATA)
    header = next(csv.reader([source.readline().decode("cp1252", errors="replace")]), [])
    source.seek(0)
    selected = [normalized_column(col) for col in header if normalized_column(col) in allowed]
    if len(selected) != len(set(selected)):
        raise ValueError("Conflicting predictive, label, or metadata columns in an original CSV.")
    chunks = pd.read_csv(
        source, usecols=lambda col: normalized_column(col) in allowed,
        encoding="cp1252", encoding_errors="replace", chunksize=chunksize, low_memory=False,
    )
    for chunk in chunks:
        chunk = chunk.rename(columns=normalized_column)
        if "label" not in chunk:
            raise ValueError("The original dataset must contain a Label column.")
        yield chunk


def prepare(path, *, limit=None, seed=565, exclude=("Monday",), source_url=None):
    if limit is not None and limit < 10:
        raise ValueError("A sample limit must be at least 10 rows.")
    rng = np.random.default_rng(seed)
    retained = []
    quality = Counter()
    available_counts = Counter()
    file_counts = {}
    excluded_files = []
    with sources(path) as entries:
        for name, opener in entries:
            if any(name.casefold().startswith(prefix.casefold()) for prefix in exclude):
                excluded_files.append(name)
                continue
            counts = Counter()
            with opener() as source:
                for chunk in read_chunks(source):
                    quality["input_rows"] += len(chunk)
                    if "protocol" not in chunk:
                        raise ValueError("Use GeneratedLabelledFlows, which includes protocol metadata for TCP/UDP eligibility.")
                    label_present = chunk["label"].notna() & chunk["label"].astype("string").str.strip().ne("")
                    quality["missing_label_rows"] += int((~label_present).sum())
                    chunk = chunk.loc[label_present]
                    labels = normalize_labels(chunk["label"])
                    counts.update(labels)
                    protocol = pd.to_numeric(chunk["protocol"], errors="coerce")
                    keep = protocol.isin([6, 17])
                    quality["excluded_non_tcp_udp"] += int((~keep).sum())
                    features = project_features(chunk.loc[keep], quality=quality)
                    structural = (features["total_fwd_packets"].fillna(0) + features["total_backward_packets"].fillna(0)) > 0
                    quality["excluded_invalid_packet_count_rows"] += int((~structural).sum())
                    features = features.loc[structural]
                    label = labels.loc[features.index]
                    available_counts.update(label)
                    if features.empty:
                        continue
                    features["original_label"] = label
                    features["label_raw"] = chunk.loc[features.index, "label"]
                    features["target"] = label.ne("BENIGN").astype("int8")
                    features["capture_file"] = name
                    features["source_row"] = features.index + 2
                    for column in METADATA:
                        if column in chunk:
                            features[column] = chunk.loc[features.index, column]
                    if limit is None:
                        retained.append(features)
                    else:
                        features["_sample_key"] = rng.random(len(features))
                        pooled = pd.concat([*retained, features], ignore_index=True)
                        retained = [pooled.nsmallest(limit, "_sample_key")]
            file_counts[name] = dict(counts)
    if not retained:
        raise ValueError("No eligible TCP/UDP rows were found in the data selection.")
    dataset = pd.concat(retained, ignore_index=True)
    if limit is not None:
        dataset = dataset.sort_values("_sample_key").drop(columns="_sample_key").reset_index(drop=True)
    if dataset["target"].nunique() != 2:
        raise ValueError("Training data must contain both benign and recognized attack labels.")
    source = Path(path)
    hashes = {source.name: file_sha256(source)} if source.is_file() else {
        str(name.relative_to(source)): file_sha256(name) for name in sorted(source.rglob("*.csv"))
    }
    provenance = {
        "publisher": "Canadian Institute for Cybersecurity, University of New Brunswick",
        "dataset": "CIC-IDS2017", "official_source": OFFICIAL_SOURCE,
        "acquisition_url": source_url, "sha256": hashes, "schema_hash": SCHEMA_HASH,
        "sample_limit": limit, "seed": seed, "excluded_capture_prefixes": list(exclude),
        "excluded_files": excluded_files, "input_class_counts_by_file": file_counts,
        "quality": dict(quality), "eligible_classes": dict(available_counts),
        "prepared_rows": len(dataset), "prepared_classes": dataset["original_label"].value_counts().to_dict(),
    }
    return dataset, provenance


def save_prepared(dataset, provenance, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    dataset.to_parquet(output / "flows.parquet", index=False)
    provenance = {**provenance, "prepared_sha256": file_sha256(output / "flows.parquet")}
    write_json(output / "provenance.json", provenance)
