"""Stream complete captures to legacy-feature Parquet outside the application upload limits."""

import argparse
from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.extraction.flows import METADATA, PcapExtractor
from network_forensics.extraction.schema import EXTRACTOR_VERSION, FEATURES, SCHEMA_HASH


@dataclass(frozen=True)
class OfflineLimits:
    max_bytes: int = 16 * 1024**3
    max_packets: int = 250_000_000
    max_flows: int = 100_000_000


class DiskDirections:
    """Keep historical flow orientations on disk instead of keeping every expired key in RAM."""

    def __init__(self, database):
        self.connection = database
        database.execute("CREATE TABLE directions (key TEXT PRIMARY KEY, record TEXT NOT NULL) WITHOUT ROWID")

    @staticmethod
    def address(peer):
        return (peer[0].hex(), peer[1])

    def code(self, key):
        return json.dumps((key[0], *(self.address(peer) for peer in key[1:])), separators=(",", ":"))

    def __setitem__(self, key, value):
        self.connection.execute("INSERT OR REPLACE INTO directions VALUES (?, ?)",
                                (self.code(key), json.dumps([self.address(peer) for peer in value])))

    def pop(self, key, default):
        digest = self.code(key)
        row = self.connection.execute("SELECT record FROM directions WHERE key = ?", (digest,)).fetchone()
        if row is None:
            return default
        self.connection.execute("DELETE FROM directions WHERE key = ?", (digest,))
        return tuple((bytes.fromhex(address), port) for address, port in json.loads(row[0]))


def export(capture, output, *, batch_size=16000, active_limit=250000):
    if batch_size < 1 or active_limit < 1:
        raise ValueError("Batch and active flow limits must be positive.")
    output.parent.mkdir(parents=True, exist_ok=True)
    sidecar = output.with_suffix(".json")
    source_sha = file_sha256(capture)
    key = {"capture_sha256": source_sha, "schema_hash": SCHEMA_HASH, "extractor_version": EXTRACTOR_VERSION}
    if sidecar.is_file() and output.is_file():
        prior = json.loads(sidecar.read_text())
        if all(prior.get(name) == value for name, value in key.items()) and file_sha256(output) == prior.get("parquet_sha256"):
            return prior
    with TemporaryDirectory(dir=output.parent) as work:
        location = Path(work)
        parquet = location / "flows.parquet"
        rows, count, writer = [], 0, None

        def flush():
            nonlocal count, writer
            frame = pd.DataFrame.from_records(rows, columns=(*METADATA, *FEATURES))
            # Nullable measurement values use the same floating representation in every row group.
            frame[list(FEATURES)] = frame.loc[:, FEATURES].astype("float64")
            table = pa.Table.from_pandas(frame, preserve_index=False, schema=writer.schema if writer else None)
            if writer is None:
                writer = pq.ParquetWriter(parquet, table.schema, compression="zstd")
            writer.write_table(table)
            count += len(rows)
            rows.clear()

        def consume(row):
            rows.append(row)
            if len(rows) >= batch_size:
                flush()

        try:
            with closing(sqlite3.connect(location / "directions.db")) as connection, capture.open("rb") as stream:
                result = PcapExtractor().extract(stream, limits=OfflineLimits(), row_sink=consume,
                                                 timeout_store=DiskDirections(connection), active_limit=active_limit)
            if result.capture_sha256 != source_sha:
                raise ValueError("The capture changed during extraction.")
            if rows or writer is None:
                flush()
        finally:
            if writer:
                writer.close()
        proof = {**key, "capture": capture.name, "flows": count, "storage_order": "flow closure",
                 "stats": result.stats.as_dict(), "parquet_sha256": file_sha256(parquet)}
        parquet.replace(output)
        write_json(sidecar, proof)
    return proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--batch-size", type=int, default=16000)
    parser.add_argument("--active-limit", type=int, default=250000)
    args = parser.parse_args()
    result = export(args.capture, args.output, batch_size=args.batch_size, active_limit=args.active_limit)
    print(result["capture"], result["stats"]["packets"], result["flows"], result["parquet_sha256"], flush=True)
