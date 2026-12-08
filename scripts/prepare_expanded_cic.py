"""Prepare every original CIC-IDS2017 labeled table with resumable Parquet shards."""

import argparse
from collections import Counter
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from network_forensics.data.cicids import MIRROR, OFFICIAL_SOURCE, file_sha256, read_chunks, sources, write_json
from network_forensics.extraction.schema import FEATURES, SCHEMA_HASH
from network_forensics.models.training import feature_groups
from network_forensics.preprocessing.schema import normalize_labels, project_features

ARCHIVE = Path("data/raw/GeneratedLabelledFlows.zip")
OUTPUT = Path("data/processed/cic2017-expanded")
SOURCE_HASH = "7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a"
VERSION = 1


def shard(name, opener, filename, cache_key):
    out, note = filename, filename.with_suffix(".json")
    if note.exists() and out.exists():
        import json
        cached = json.loads(note.read_text())
        if cached.get("cache_key") == cache_key and cached.get("sha256") == file_sha256(out):
            return cached
    effects, input_labels, prepared = Counter(), Counter(), Counter()
    temporary = out.with_suffix(".tmp")
    writer = None
    try:
        with opener() as stream:
            for chunk in read_chunks(stream):
                effects["original_rows"] += len(chunk)
                label_present = chunk["label"].notna() & chunk["label"].astype("string").str.strip().ne("")
                effects["missing_labels"] += int((~label_present).sum())
                chunk = chunk.loc[label_present]
                labels = normalize_labels(chunk["label"])
                input_labels.update(labels)
                protocols = pd.to_numeric(chunk["protocol"], errors="coerce")
                supported = protocols.isin([6, 17])
                effects["unsupported_protocol"] += int((~supported).sum())
                features = project_features(chunk.loc[supported], quality=effects)
                structural = (features["total_fwd_packets"].fillna(0) + features["total_backward_packets"].fillna(0)).gt(0)
                effects["invalid_packet_count"] += int((~structural).sum())
                features = features.loc[structural]
                if features.empty:
                    continue
                exact, near = feature_groups(features)
                original = labels.loc[features.index]
                prepared.update(original)
                compact = features.astype("float32").assign(
                    exact=exact, near=near, protocol=protocols.loc[features.index].astype("uint8"),
                    attack=original.astype(str), target=original.ne("BENIGN").astype("uint8"),
                    capture_file=name, day=name.split("-")[0],
                )
                table = pa.Table.from_pandas(compact, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                writer.write_table(table)
        if writer is None:
            raise ValueError(f"No eligible rows in {name}.")
    finally:
        if writer:
            writer.close()
    temporary.replace(out)
    meta = {"file": name, "cache_key": cache_key, "sha256": file_sha256(out), "quality": dict(effects),
            "original_labels": dict(input_labels), "prepared_labels": dict(prepared), "eligible": sum(prepared.values())}
    write_json(note, meta)
    return meta


def prepare(path, output):
    digest = file_sha256(path)
    if digest != SOURCE_HASH:
        raise ValueError("The archive differs from the previously verified full CIC-IDS2017 release.")
    parts = output / "shards"
    parts.mkdir(parents=True, exist_ok=True)
    info, paths = [], []
    with sources(path) as entries:
        if len(entries) != 8:
            raise ValueError("Expected the eight official labeled capture tables.")
        for index, (name, opener) in enumerate(entries):
            output_part = parts / f"{index:02d}.parquet"
            entry = shard(name, opener, output_part, [VERSION, digest, SCHEMA_HASH, name])
            info.append(entry)
            paths.append(output_part)
            print(name, entry["quality"]["original_rows"], entry["eligible"], flush=True)
    keys = pd.concat([pd.read_parquet(path, columns=["exact", "target", "near"]) for path in paths], ignore_index=True)
    conflict = keys.groupby("exact", sort=False)["target"].transform("nunique").gt(1)
    duplicate = keys["exact"].duplicated() & ~conflict
    keep = ~(conflict | duplicate)
    cache_key = [entry["sha256"] for entry in info]
    destination = output / "unique.parquet"
    temporary = destination.with_suffix(".tmp")
    writer, offset, retained = None, 0, []
    try:
        for part, entry in zip(paths, info, strict=True):
            eligible = pd.read_parquet(part)
            selection = keep.iloc[offset:offset+len(eligible)].to_numpy()
            retained_frame = eligible.loc[selection]
            entry.update(retained=len(retained_frame), duplicate=int(duplicate.iloc[offset:offset+len(eligible)].sum()),
                         conflicting_labels=int(conflict.iloc[offset:offset+len(eligible)].sum()),
                         retained_labels=retained_frame["attack"].value_counts().astype(int).to_dict())
            offset += len(eligible)
            table = pa.Table.from_pandas(retained_frame, preserve_index=False)
            retained.append(retained_frame[["day", "attack", "target", "protocol"]])
            if writer is None:
                writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
            writer.write_table(table)
    finally:
        if writer:
            writer.close()
    temporary.replace(destination)
    counts = pd.concat(retained, ignore_index=True)
    manifest = {"schema": VERSION, "feature_schema": SCHEMA_HASH, "archive": path.name if isinstance(path, Path) else str(path),
                "archive_sha256": digest, "official_source": OFFICIAL_SOURCE,
                "acquisition_url": MIRROR + "/GeneratedLabelledFlows.zip", "archive_bytes": path.stat().st_size,
                "files": info, "cached_shards": cache_key, "original_rows": sum(item["quality"]["original_rows"] for item in info),
                "eligible": len(keys), "duplicates": int(duplicate.sum()), "conflicting_label_rows": int(conflict.sum()),
                "retained": len(counts), "labels": counts["attack"].value_counts().to_dict(),
                "target": counts["target"].value_counts().to_dict(), "protocol": counts["protocol"].value_counts().to_dict(),
                "day": counts["day"].value_counts().to_dict(), "sha256": file_sha256(destination)}
    write_json(output / "expanded.json", manifest)
    print("Expanded rows:", manifest["retained"], "exact duplicates:", manifest["duplicates"],
          "conflicting labels:", manifest["conflicting_label_rows"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ARCHIVE)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    prepare(args.archive, args.output)
