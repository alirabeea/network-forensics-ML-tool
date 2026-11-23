"""Normalize CIC headers and project inputs onto an explicit numeric allowlist."""

import re

import numpy as np
import pandas as pd

from network_forensics.extraction.schema import FEATURES


def normalized_column(name):
    name = str(name).lstrip("\ufeff").strip().lower().replace("/s", " per second")
    return re.sub(r"[^a-z0-9]+", "_", name).strip("_")


ATTACK_LABELS = {
    "bot": "Bot", "ddos": "DDoS", "dos_goldeneye": "DoS GoldenEye",
    "dos_hulk": "DoS Hulk", "dos_slowhttptest": "DoS Slowhttptest",
    "dos_slowloris": "DoS slowloris", "ftp_patator": "FTP-Patator",
    "heartbleed": "Heartbleed", "infiltration": "Infiltration",
    "infilteration": "Infiltration", "portscan": "PortScan",
    "ssh_patator": "SSH-Patator", "web_attack_brute_force": "Web Attack - Brute Force",
    "web_attack_sql_injection": "Web Attack - SQL Injection", "web_attack_xss": "Web Attack - XSS",
}
LABELS = {"benign": "BENIGN", **ATTACK_LABELS}


def normalize_labels(values):
    keys = values.astype("string").str.strip().str.lower().str.replace(r"[^a-z0-9]+", "_", regex=True).str.strip("_")
    labels = keys.map(LABELS)
    if labels.isna().any():
        bad = values[labels.isna()].astype("string").fillna("<missing>").unique()[:8]
        raise ValueError(f"Missing or unrecognized CIC-IDS2017 label: {', '.join(bad)}.")
    return labels


def project_features(frame, *, quality=None):
    normalized = frame.rename(columns=normalized_column)
    duplicates = set(normalized.columns[normalized.columns.duplicated()]) & set(FEATURES)
    if duplicates:
        raise ValueError(f"Conflicting feature names: {', '.join(sorted(duplicates))}.")
    missing = set(FEATURES) - set(normalized.columns)
    if missing:
        raise ValueError(f"Missing required features: {', '.join(sorted(missing))}.")
    features = normalized.loc[:, list(FEATURES)].apply(pd.to_numeric, errors="coerce").astype("float64")
    raw = features.to_numpy()
    invalid = np.isinf(raw) | (raw < 0)
    if quality is not None:
        quality["missing_or_nonnumeric_cells"] += int(np.isnan(raw).sum())
        quality["infinite_cells"] += int(np.isinf(raw).sum())
        quality["negative_finite_cells"] += int(((raw < 0) & np.isfinite(raw)).sum())
    return features.mask(invalid)
