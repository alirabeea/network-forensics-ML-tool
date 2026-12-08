"""Generate archival plots and tables from adaptive-ensemble measurements."""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

PAPER = Path("reports/paper")
FIGURES = PAPER / "figures" / "adaptive"
TABLES = PAPER / "tables"
INK = "#213957"
TEAL = "#147878"
ORANGE = "#be6a28"


def read(name):
    return json.loads((PAPER / name).read_text())


def save(figure, stem):
    for suffix in ("png", "svg"):
        destination = FIGURES / f"{stem}.{suffix}"
        figure.savefig(destination, dpi=250, bbox_inches="tight", facecolor="white")
        if suffix == "svg":
            destination.write_text("\n".join(line.rstrip() for line in destination.read_text().splitlines()) + "\n")
    plt.close(figure)


def main():
    FIGURES.mkdir(parents=True, exist_ok=True)
    study = read("ADAPTIVE_ENSEMBLE.json")
    search = read("ADAPTIVE_TRIALS.json")
    learn = read("ADAPTIVE_LEARNING.json")
    points = pd.DataFrame([
        {"trial": row["id"], "strategy": row["parameters"]["strategy"], "fpr": row["validation"]["fpr"],
         "recall": row["validation"]["recall"], "balanced_accuracy": row["selection"]["capture_balanced_accuracy"],
         "selected": row["selected"]} for row in search["trials"]
    ])
    points.to_csv(TABLES / "ADAPTIVE_TRIAL_TRADEOFFS.csv", index=False)
    fig, ax = plt.subplots(figsize=(6.4, 3.3), layout="constrained")
    for method, rows in points.groupby("strategy"):
        ax.scatter(100 * rows["fpr"], 100 * rows["recall"], label=method, s=44, alpha=.70)
    chosen = points.loc[points["selected"]]
    ax.scatter(100 * chosen["fpr"], 100 * chosen["recall"], label="Selected", marker="*", color=INK, s=200)
    ax.axvline(1, color=ORANGE, linestyle=":", lw=1)
    ax.axhline(95, color=ORANGE, linestyle=":", lw=1)
    ax.set(xlabel="False-positive rate (%)", ylabel="Malicious recall (%)", title="Capture-group development tradeoffs")
    ax.legend(loc="lower right", frameon=False, ncols=2)
    ax.grid(alpha=.18)
    save(fig, "trial-tradeoffs")

    metrics = pd.DataFrame([
        {"cohort": cohort, "model": model, **entry["profiles"]["Balanced"],
         "macro_family_recall": entry["macro_family_recall"], "inference_seconds": entry["inference_seconds"]}
        for cohort in ("independent", "historical") for model, entry in study[cohort]["results"].items()
    ])
    metrics.to_csv(TABLES / "ADAPTIVE_EVALUATION.csv", index=False)
    fig, ax = plt.subplots(figsize=(6.4, 3.15), layout="constrained")
    chosen_names = {"Prior weighted ensemble": "Release", "Adaptive ensemble": "Selected candidate",
                    "Capture-balanced Histogram Gradient Boosting": "Capture-balanced HGB"}
    family = "C&C-HeartBeat"
    values = [study["historical"]["results"][key]["by_attack"][family] for key in chosen_names]
    ax.barh(list(chosen_names.values()), [row["tp"] for row in values], color=TEAL, label="Detected")
    ax.barh(list(chosen_names.values()), [row["fn"] for row in values], left=[row["tp"] for row in values],
            color=ORANGE, label="Missed")
    ax.set(xlabel="Labeled C&C-HeartBeat flows", title="Rare behavior on the historical Gafgyt recording", xlim=(0, 43))
    ax.legend(frameon=False, loc="lower right")
    save(fig, "rare-family-recall")

    rows = pd.DataFrame([{"rows": row["training_rows"], "policy": method, **row[key]}
                         for row in learn["points"] for key, method in
                         (("fixed", "Frozen threshold"), ("recalibrated", "Size-specific threshold"))])
    rows.to_csv(TABLES / "ADAPTIVE_LEARNING_CURVES.csv", index=False)
    fig, ax = plt.subplots(figsize=(6.4, 3.2), layout="constrained")
    for (method, values), color in zip(rows.groupby("policy"), (TEAL, ORANGE), strict=True):
        ax.plot(values["rows"], 100 * values["balanced_accuracy"], marker="o", label=method, color=color)
    ax.set(xscale="log", xlabel="Fitted rows", ylabel="Balanced accuracy (%)", title="Same CIC holdout with two threshold policies")
    ax.set_ylim(0, 100)
    ax.legend(loc="lower right", frameon=False)
    ax.grid(alpha=.20)
    save(fig, "threshold-learning-curves")


if __name__ == "__main__":
    main()
