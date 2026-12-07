"""Reproduce publication figures and selected model tables from frozen evidence."""

from pathlib import Path
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter
import numpy as np
import pandas as pd

from network_forensics.evaluation.performance import load_evaluation, normalized_matrix, pareto_front, trial_heatmap

ROOT = Path(__file__).resolve().parents[1] / "reports/paper"
BLUE, TEAL, RED, GRAY = "#285680", "#177b75", "#aa4e4e", "#526675"
PRIOR, CANDIDATE = "Prior weighted ensemble", "Optimized ensemble"
FIGURES = ROOT / "figures/optimization"
TABLES = ROOT / "tables"


def save(figure, name):
    figure.savefig(FIGURES / f"{name}.png", dpi=240, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def percent_axes(axes, *labels):
    for axis, label in zip(axes, labels, strict=True):
        axis.set(xlim=(0, 1.01), ylim=(0, 1.03))
        axis.xaxis.set_major_formatter(PercentFormatter(1))
        axis.yaxis.set_major_formatter(PercentFormatter(1))
        axis.set_title(label, loc="left", fontweight="bold")
        axis.grid(alpha=.2)


def independent_figures(data):
    cohort = data["cohorts"]["independent"]["results"]
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 4.15), layout="constrained")
    percent_axes(axes, "Precision–recall", "Receiver operating characteristic")
    for kind, axis in zip(["pr", "roc"], axes, strict=True):
        for name, color, style in [(PRIOR, BLUE, "-"), (CANDIDATE, RED, "--"),
                                    ("Optimized Logistic Regression", TEAL, ":")]:
            values = cohort[name]["curve"][kind]
            axis.plot(values["x"], values["y"], style, color=color, label=name,
                      drawstyle="steps-post" if kind == "pr" else "default")
    axes[0].set(xlabel="Malicious recall", ylabel="Malicious precision")
    axes[1].set(xlabel="False-positive rate", ylabel="True-positive rate")
    axes[1].plot([0, 1], [0, 1], color=GRAY, linestyle=":", alpha=.7)
    axes[1].legend(fontsize=8, loc="lower right")
    save(fig, "detection-curves")
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 3.75), layout="constrained")
    for name, axis in zip([PRIOR, CANDIDATE], axes, strict=True):
        counts = normalized_matrix(cohort[name]["profiles"]["Balanced"])
        color_values = normalized_matrix(cohort[name]["profiles"]["Balanced"], percent=True)
        axis.imshow(color_values, cmap="Blues", vmin=0, vmax=100)
        axis.set_xticks([0, 1], ["Predicted benign", "Predicted malicious"])
        axis.set_yticks([0, 1], ["Actual benign", "Actual malicious"])
        axis.set_title(name, loc="left", fontweight="bold")
        for y, x in np.ndindex(2, 2):
            value = color_values[y][x]
            axis.text(x, y, f"{counts[y][x]:,}\n{value:.2f}%", ha="center", va="center",
                      color="white" if value > 50 else BLUE)
    save(fig, "independent-confusion")


def comparisons(data):
    cohorts = data["cohorts"]
    fig, axes = plt.subplots(1, 2, figsize=(10.1, 4.0), layout="constrained")
    labels = ("Development", "Independent", "Earlier IoT-23", "CIC Monday")
    entries = ("grouped", "independent", "earlier_iot", "Monday-bounded.pcapng")
    for ax, metric, title in [(axes[0], "recall", "Malicious recall"), (axes[1], "fpr", "False-positive rate")]:
        for index, (name, color) in enumerate([(PRIOR, BLUE), (CANDIDATE, TEAL)]):
            points = [cohorts[key]["results"].get(name, {}).get("profiles", {}).get("Balanced", {}).get(metric)
                      for key in entries]
            x = np.arange(len(labels)) + (index-.5)*.34
            ax.bar(x, [np.nan if value is None else value for value in points], width=.32, color=color, label=name)
        ax.set_xticks(range(len(labels)), labels, rotation=14, ha="right")
        ax.yaxis.set_major_formatter(PercentFormatter(1))
        ax.set(ylim=(0, 1.09), title=title)
        ax.grid(axis="y", alpha=.2)
    axes[0].legend(frameon=False, fontsize=8, loc="upper right")
    save(fig, "cohort-comparison")
    fig, (left, right) = plt.subplots(1, 2, figsize=(10.1, 4.0), layout="constrained")
    optimized = cohorts["grouped"]["results"][CANDIDATE]
    values = pd.DataFrame(optimized["curve"]["thresholds"])
    for metric, color in [("recall", TEAL), ("fpr", RED), ("f1", BLUE)]:
        label = {"fpr": "False-positive rate", "f1": "F1", "recall": "Recall"}[metric]
        left.step(values["threshold"], values[metric], label=label, where="post", color=color)
    left.axvline(optimized["profiles"]["Balanced"]["threshold"], color=GRAY, linestyle=":", label="Balanced cutoff")
    left.set(xlabel="Weighted-vote cutoff", title="Grouped validation thresholds", ylim=(0, 1.03))
    left.legend(fontsize=8, frameon=False, loc="lower left")
    contrasts = [("Tuesday cohort", "Tuesday-bounded.pcapng"), ("Later Tuesday cohort", "Tuesday-late-bounded.pcapng")]
    for i, (name, color) in enumerate([(PRIOR, BLUE), (CANDIDATE, TEAL), ("Optimized Histogram Gradient Boosting", RED)]):
        attacks = [cohorts[key]["results"][name]["by_attack"]["FTP-Patator"] for _, key in contrasts]
        positions = np.arange(len(contrasts)) + (i-1)*.22
        right.bar(positions, [entry["recall"] for entry in attacks], width=.20, color=color, label=name)
        for x, entry in zip(positions, attacks, strict=True):
            right.annotate(f"{entry['tp']}/{entry['malicious']}", (x, entry["recall"]), xytext=(0, 4),
                           textcoords="offset points", ha="center", fontsize=8)
    right.set_xticks(range(len(contrasts)), [label for label, _ in contrasts])
    right.set(title="FTP-Patator diagnostic recall", ylim=(0, 1.03))
    right.legend(fontsize=7, frameon=False, loc="upper left")
    for axis in (left, right):
        axis.yaxis.set_major_formatter(PercentFormatter(1))
        axis.grid(axis="y", alpha=.2)
    save(fig, "thresholds-and-ftp")


def search_figures(trial_rows):
    forest = [row for row in trial_rows if row["model"] == "forest" and row["protocol"] == "grouped"]
    fig, axes = plt.subplots(2, 2, figsize=(10, 7), layout="constrained")
    selected = next(row for row in forest if row["selected"])
    xs, ys, cells = trial_heatmap(forest, "n_estimators", "max_depth", "f1")
    values = np.array([[np.nan if cell["mean"] is None else cell["mean"] for cell in cells if cell["y"] == label]
                       for label in ys])
    masked = np.ma.masked_invalid(values)
    heat = axes[0, 0].imshow(masked, cmap="GnBu", vmin=0, vmax=1)
    fig.colorbar(heat, ax=axes[0, 0], shrink=.65).formatter = PercentFormatter(1)
    axes[0, 0].set_xticks(range(len(xs)), xs)
    axes[0, 0].set_yticks(range(len(ys)), ys)
    axes[0, 0].set(xlabel="Trees", ylabel="Depth", title="Observed mean F1")
    for (i, j), value in np.ndenumerate(values):
        if np.isfinite(value):
            axes[0, 0].text(j, i, f"{value:.2f}", ha="center", va="center", color="white" if value > .6 else BLUE)
    frontier = pareto_front(forest)
    for row in forest:
        train, val = row["mean_train"]["f1"], row["mean_validation"]["f1"]
        trees = row["parameters"]["n_estimators"]
        status = row["selected"] or row["id"] in frontier
        axes[0, 1].scatter(trees, row["validation"]["f1"], c=RED if row["selected"] else BLUE,
                           marker="D" if row["selected"] else "o", s=40 if row["selected"] else 20)
        axes[1, 0].scatter(row["validation"]["fpr"], row["validation"]["recall"], c=RED if status else BLUE,
                           marker="D" if row["selected"] else "o")
        axes[1, 1].errorbar(trees, train["mean"], yerr=train["std"], fmt=".", c=BLUE, alpha=.45)
        axes[1, 1].errorbar(trees, val["mean"], yerr=val["std"], fmt=".", c=TEAL, alpha=.65)
    axes[0, 1].set(xlabel="Trees", ylabel="Pooled validation F1", title=f"Trial scores · {selected['id']} selected")
    axes[1, 0].set(xlabel="FPR", ylabel="Recall", title="Pareto trials and selected configuration")
    axes[1, 1].set(xlabel="Trees", ylabel="Mean F1 ± fold SD", title="Training (blue) and validation (teal)")
    for ax in (axes[0, 1], *axes[1]):
        ax.set_ylim(0, 1.2 if ax == axes[1, 1] else 1.03)
        ax.yaxis.set_major_formatter(PercentFormatter(1))
        ax.grid(alpha=.16)
    axes[1, 0].xaxis.set_major_formatter(PercentFormatter(1))
    save(fig, "random-forest-search")


def cohort_table(data, trials):
    row_data = [{"cohort": key, "dataset": cohort["label"], "protocol": cohort["protocol"], "model": name, "profile": pt,
                 **row} for key, cohort in data["cohorts"].items() for name, result in cohort["results"].items()
                for pt, row in result["profiles"].items()]
    pd.DataFrame(row_data).to_csv(TABLES / "FINAL_MODEL_COMPARISON.csv", index=False)
    chosen = [{"trial": row["id"], "protocol": row["protocol"], "model": row["estimator"],
               "parameters": json.dumps(row["parameters"], sort_keys=True), **row["validation"]}
              for row in trials if row["selected"]]
    pd.DataFrame(chosen).to_csv(TABLES / "FINAL_SELECTED_PARAMETERS.csv", index=False)


def main():
    FIGURES.mkdir(parents=True, exist_ok=True)
    data, trials = load_evaluation(ROOT)
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.labelcolor": "#182f47", "text.color": "#182f47"})
    independent_figures(data)
    comparisons(data)
    search_figures(trials["trials"])
    cohort_table(data, trials["trials"])


if __name__ == "__main__":
    main()
