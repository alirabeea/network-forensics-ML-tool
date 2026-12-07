"""Export comparable cohort metrics and the capture-generalization correction figure."""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import PercentFormatter

from network_forensics.evaluation.baselines import add_baselines, balanced_f1
from network_forensics.evaluation.performance import load_evaluation, pareto_front

ROOT = Path("reports/paper")
FIELDS = ("accuracy", "precision", "recall", "f1", "balanced_accuracy", "mcc", "specificity",
          "fpr", "fnr", "average_precision", "roc_auc", "tp", "fp", "tn", "fn", "coverage")


def main():
    archive, _ = load_evaluation(ROOT)
    correction = json.loads((ROOT / "GENERALIZATION_CORRECTION.json").read_text())
    current = add_baselines({"models": {}, "cohorts": correction["cohorts"]})
    cohorts = current["cohorts"]
    all_cohorts = {**add_baselines(archive)["cohorts"], **cohorts}
    records = []
    for key, cohort in all_cohorts.items():
        for model, result in cohort["results"].items():
            parts = [("Pooled", result["profiles"]["Balanced"]), *result["by_capture"].items()]
            for capture, row in parts:
                records.append({"cohort": key, "model": model, "capture": capture,
                                **{field: row.get(field) for field in FIELDS},
                                "balanced_f1": balanced_f1(row), "threshold": row["threshold"]})
    pd.DataFrame(records).to_csv(ROOT / "tables/GENERALIZATION_COMPARISON.csv", index=False)

    trial_rows = correction["trials"]
    axes = (("fpr", "recall", False), ("fpr", "f1", False), ("specificity", "recall", True),
            ("inference_seconds", "mcc", False))
    frontier = []
    for x, y, maximize_x in axes:
        for ident in sorted(pareto_front(trial_rows, x, y, maximize_x=maximize_x)):
            frontier.append({"x": x, "y": y, "trial": ident})
    pd.DataFrame(frontier).to_csv(ROOT / "tables/GENERALIZATION_PARETO.csv", index=False)

    fig, axes = plt.subplots(2, 2, figsize=(10, 6.4), layout="constrained")
    names = ("Always malicious", "Prior weighted ensemble", "Optimized ensemble", "Grouped generalization candidate")
    labels = ("Always malicious", "Release vote", "Optimized vote", "Grouped candidate")
    for key, axis, title in (("diagnostic_rerun", axes[0, 0], "Kenjiro + Somfy diagnostic"),
                             ("fresh_capture", axes[0, 1], "New capture recordings")):
        results = cohorts[key]["results"]
        for index, (metric, label) in enumerate((("recall", "Recall"), ("fpr", "FPR"), ("balanced_accuracy", "Balanced accuracy"))):
            rates = [results[name]["profiles"]["Balanced"][metric] for name in names]
            axis.bar(np.arange(len(names)) + (index - 1) * .25, rates, .24, label=label)
        axis.axhline(.01, linestyle=":", color="#9c332d", linewidth=1)
        axis.set(xticks=np.arange(len(names)), xticklabels=labels, title=title, ylim=(0, 1.05))
        axis.tick_params(axis="x", labelrotation=15)
        axis.yaxis.set_major_formatter(PercentFormatter(1))
    axes[0, 0].legend(loc="upper left", fontsize=8)
    diagnostic = cohorts["diagnostic_rerun"]
    axis = axes[1, 0]
    for name, label in zip(names[1:], labels[1:], strict=True):
        coords = diagnostic["results"][name]["curve"]["roc"]
        axis.plot(coords["x"], coords["y"], label=label)
    axis.plot([0, 1], [0, 1], ":", color="gray", label="Chance")
    axis.set(xlabel="False-positive rate", ylabel="Recall", title="Diagnostic ROC")
    axis.legend(loc="lower right", fontsize=8)

    axis = axes[1, 1]
    for name, label in zip(names[1:], labels[1:], strict=True):
        coords = diagnostic["results"][name]["curve"]["pr"]
        axis.step(coords["x"], coords["y"], where="post", label=label)
    axis.axhline(diagnostic["classes"]["1"] / diagnostic["rows"], linestyle=":", color="gray", label="Prevalence")
    axis.set(xlabel="Recall", ylabel="Precision", title="Diagnostic precision–recall")
    axis.legend(loc="lower left", fontsize=8)
    fig.savefig(ROOT / "figures/optimization/generalization-correction.png", dpi=180)
    plt.close(fig)


if __name__ == "__main__":
    main()
