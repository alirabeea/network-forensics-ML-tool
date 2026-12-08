"""Generate expansion comparison tables and publication figures from saved measurements."""

from pathlib import Path
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter, StrMethodFormatter
import numpy as np
import pandas as pd

ROOT = Path("reports/paper")
PLOTS = ROOT / "figures" / "expansion"
TABLES = ROOT / "tables"
OLD, NEW = "Prior weighted ensemble", "Capture-balanced research ensemble"


def save(figure, name):
    figure.savefig(PLOTS / (name + ".png"), dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def main():
    data = json.loads((ROOT / "DATASET_EXPANSION.json").read_text())
    PLOTS.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    learning = pd.DataFrame([{**{k: v for k, v in row.items() if k != "metrics"}, **row["metrics"]}
                             for row in data["learning"]])
    learning.to_csv(TABLES / "EXPANDED_LEARNING_CURVES.csv", index=False)
    results = [{"cohort": key, "model": model, **row["profiles"]["Balanced"]}
               for key, cohort in data["cohorts"].items() for model, row in cohort["results"].items()]
    pd.DataFrame(results).to_csv(TABLES / "EXPANDED_MODEL_COMPARISON.csv", index=False)

    fig, axes = plt.subplots(1, 2, figsize=(10, 3.5), layout="constrained")
    for axis, metrics in zip(axes, [("balanced_accuracy", "recall", "specificity"), ("fpr", "f1")], strict=True):
        boosting = learning.loc[learning["model"].eq("hist_gradient_boosting")]
        for metric in metrics:
            axis.plot(boosting["training_rows"], boosting[metric], "-o",
                      label=metric.replace("_", " ").replace("fpr", "false-positive rate").capitalize())
        axis.set(xscale="log", ylim=[0, 1.03], xlabel="Actual rows passed to each boosting fit")
        axis.set_xticks([10_000, 100_000, 1_000_000])
        axis.xaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
        axis.yaxis.set_major_formatter(PercentFormatter(1))
        axis.grid(alpha=.23)
        axis.legend(loc="best", fontsize=8, frameon=False)
    save(fig, "measured-learning-curves")

    fig, axes = plt.subplots(1, 2, figsize=(10, 3.5), layout="constrained")
    raw = data["cohorts"]["expansion_fresh"]["results"]
    capture = raw[OLD]["by_capture"]
    for ax, metric, title in zip(axes, ("fpr", "recall"), ("Benign false-positive rate", "Malicious recall"), strict=True):
        for offset, model, color in ((-.17, OLD, "#285680"), (.17, NEW, "#177b75")):
            values = [raw[model]["by_capture"][name][metric] for name in capture]
            ax.bar(np.arange(len(capture)) + offset, [value if value is not None else np.nan for value in values],
                   width=.32, label="Release" if model == OLD else "Expanded raw", color=color)
        ax.set_xticks(range(len(capture)), [name.split("Capture-")[-1] for name in capture])
        ax.set(title=title, xlabel="Verified IoT-23v2 recording", ylim=(0, 1.07))
        ax.yaxis.set_major_formatter(PercentFormatter(1))
        ax.grid(alpha=.18, axis="y")
    axes[0].legend(frameon=False, fontsize=8)
    save(fig, "independent-capture-tradeoffs")


if __name__ == "__main__":
    main()
