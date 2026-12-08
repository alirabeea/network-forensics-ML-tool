"""Trivial references for a labeled evaluation cohort."""

import numpy as np

from .metrics import score_metrics
from .performance import curves

NAMES = ("Always benign", "Always malicious", "Cohort majority", "Stratified random (seed 565)")
NOTE = (
    "Cohort majority and stratified random use the observed pooled class prevalence as an evaluation reference. "
    "Random scores are independent uniform draws, with the cutoff chosen to match prevalence in expectation. "
    "Baselines use every labeled flow. Specialist metrics may cover fewer flows."
)


def add_baselines(data):
    """Build baseline results from archived labeled counts, ordered by capture and class."""
    for name in NAMES:
        data["models"][name] = {"artifact": None, "schema": "baseline", "role": "Trivial baseline"}
    for cohort in data["cohorts"].values():
        if not cohort["results"]:
            continue
        if {"Always benign", "Always malicious", "Training majority", "Stratified random"} <= cohort["results"].keys():
            continue
        reference = max(cohort["results"].values(), key=lambda model: sum(
            row["benign"] + row["malicious"] for row in model["by_capture"].values()
        ))
        labels, captures = [], {}
        start = 0
        for capture, row in sorted(reference["by_capture"].items()):
            labels.extend([0] * row["benign"])
            labels.extend([1] * row["malicious"])
            end = len(labels)
            captures[capture] = slice(start, end)
            start = end

        if start != cohort["rows"]:
            raise ValueError("Baseline capture counts do not reconcile with cohort totals.")
        y = np.asarray(labels, dtype=int)
        prevalence = y.mean() if start else 0
        rng = np.random.default_rng(565)
        configurations = (
            (np.zeros(start), .5),
            (np.ones(start), .5),
            (np.full(start, float(prevalence > .5)), .5),
            (rng.random(start), 1 - prevalence),
        )
        for name, (scores, threshold) in zip(NAMES, configurations, strict=True):
            by_capture = {}
            for capture, index in captures.items():
                part = y[index]
                positives = int(part.sum())
                by_capture[capture] = {
                    **score_metrics(part, scores[index], threshold),
                    "benign": len(part) - positives, "malicious": positives,
                }
            cohort["results"][name] = {
                "profiles": {"Balanced": score_metrics(y, scores, threshold)},
                "curve": curves(y, scores, [threshold]), "by_capture": by_capture,
                "by_attack": {}, "by_length": {}, "inference_seconds": None,
            }
    return data


def balanced_f1(row):
    """Malicious F1 when reweighting the covered classes to equal prevalence."""
    recall, fpr = row["recall"], row["fpr"]
    return 2 * recall / (1 + recall + fpr) if recall is not None and fpr is not None else None
