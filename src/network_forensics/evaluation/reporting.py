"""Recompute held-out metrics and render figures from persisted experiment scores."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import ConfusionMatrixDisplay, precision_recall_curve, roc_curve

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.metrics import score_metrics

LABELS = {"logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
          "hist_gradient_boosting": "Histogram Gradient Boosting"}
COLORS = ["#28688b", "#a64327", "#287967"]


def _save(fig, path):
    fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def build_evaluation(source, output):
    source, output = Path(source), Path(output)
    output.mkdir(parents=True, exist_ok=True)
    report = json.loads((source / "training.json").read_text())
    data = json.loads((source / "dataset.json").read_text())
    rows, errors, importances = [], [], []
    pd.Series(data["prepared_classes"], name="prepared_rows").rename_axis("label").to_csv(output / "class_distribution.csv")
    write_json(output / "data_quality.json", data["quality"])
    for protocol, study in report["protocols"].items():
        test = pd.read_parquet(source / protocol / "test_scores.parquet")
        y = test["target"]
        fig_pr, ax_pr = plt.subplots(figsize=(7, 4.2))
        fig_roc, ax_roc = plt.subplots(figsize=(7, 4.2))
        fig_cm, axs_cm = plt.subplots(1, len(study["models"]), figsize=(4 * len(study["models"]), 3.4), squeeze=False)
        for index, item in enumerate(study["models"]):
            model = item["model"]
            score = test[model]
            title = LABELS[model]
            color = COLORS[index]
            for kind, threshold in (("default", 0.5), ("selected", item["selection_threshold"])):
                measured = score_metrics(y, score, threshold)
                if measured != item[f"test_{kind}"]:
                    raise ValueError(f"Stored metrics disagree with held-out predictions for {protocol}/{model}.")
                rows.append({
                    "protocol": protocol, "model": model, "threshold_rule": kind, "cv_f1": item["cv_f1"],
                    "fit_tune_seconds": item["fit_tune_seconds"], "inference_seconds": item["inference_seconds"],
                    "inference_flows_per_second": item["flows_per_second"], "peak_process_rss_mib": item["peak_process_rss_mib"],
                    **measured,
                })
            measured = item["test_selected"]
            flags = score >= item["selection_threshold"]
            misses = test.loc[flags.ne(y), ["original_label", "capture_file", "source_row"]].copy()
            misses["error"] = np.where(y.loc[misses.index].eq(1), "false_negative", "false_positive")
            misses["protocol"], misses["model"] = protocol, model
            errors.append(misses)
            precision, recall, _ = precision_recall_curve(y, score)
            false_positive, true_positive, _ = roc_curve(y, score)
            ax_pr.plot(recall, precision, color=color, label=f"{title} ({measured['average_precision']:.3f})")
            ax_roc.plot(false_positive, true_positive, color=color, label=f"{title} ({measured['roc_auc']:.3f})")
            matrix = np.array([[measured["tn"], measured["fp"]], [measured["fn"], measured["tp"]]])
            ConfusionMatrixDisplay(matrix, display_labels=["Benign", "Malicious"]).plot(
                ax=axs_cm[0, index], cmap="Blues", colorbar=False,
            )
            axs_cm[0, index].set_title(title, fontsize=10)
            importance = pd.read_csv(source / protocol / f"{model}_importance.csv")
            importances.append(importance.assign(protocol=protocol, model=model))
            if model == study["selected_model"]:
                top = importance.nlargest(8, "f1_decrease_mean").sort_values("f1_decrease_mean")
                fig, ax = plt.subplots(figsize=(7, 4))
                ax.barh(top["feature"].str.replace("_", " "), top["f1_decrease_mean"], xerr=top["std"], color="#287967")
                ax.set(xlabel="Decrease in malicious-class F1", title=f"{title} on training validation data")
                _save(fig, output / f"{protocol}_importance.png")
                examples = test.loc[flags.ne(y)].copy()
                examples["error"] = np.where(examples["target"].eq(1), "false_negative", "false_positive")
                examples["score"] = examples[model]
                pd.concat([examples.loc[examples["target"].eq(0)].nlargest(8, "score"),
                           examples.loc[examples["target"].eq(1)].nsmallest(8, "score")]).to_csv(
                               output / f"{protocol}_error_examples.csv", index=False
                           )
        ax_pr.axhline(y.mean(), color="0.5", linestyle="--", linewidth=1, label="Malicious prevalence")
        ax_roc.plot([0, 1], [0, 1], color="0.5", linestyle="--", linewidth=1)
        for fig, ax, name, x, y_label in (
            (fig_pr, ax_pr, "pr", "Malicious-class recall", "Malicious-class precision"),
            (fig_roc, ax_roc, "roc", "False-positive rate", "Malicious-class recall"),
        ):
            ax.set(xlabel=x, ylabel=y_label, xlim=(0, 1.01), ylim=(0, 1.01))
            ax.grid(alpha=0.18)
            ax.legend(loc="lower left" if name == "pr" else "lower right", fontsize=8)
            _save(fig, output / f"{protocol}_{name}.png")
        fig_cm.tight_layout()
        _save(fig_cm, output / f"{protocol}_confusion.png")
    metrics = pd.DataFrame(rows)
    metrics.to_csv(output / "heldout_metrics.csv", index=False)
    pd.concat(importances, ignore_index=True).to_csv(output / "permutation_importance.csv", index=False)
    pd.concat(errors).groupby(["protocol", "model", "error", "original_label"]).size().rename("rows").to_csv(
        output / "error_counts_by_label.csv"
    )
    selected = metrics.loc[metrics["threshold_rule"].eq("selected")]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), sharey=True)
    for ax, (protocol, subset) in zip(axes, selected.groupby("protocol", sort=False)):
        positions = np.arange(len(subset))
        for index, metric in enumerate(("precision", "recall", "f1")):
            ax.bar(positions + (index - 1) * 0.23, subset[metric], width=0.22, label=metric.capitalize(), color=COLORS[index])
        ax.set(xticks=positions, xticklabels=[LABELS[name].replace(" ", "\n") for name in subset["model"]],
               title=protocol.capitalize(), ylim=(0, 1.06))
        ax.tick_params(axis="x", labelsize=8)
        ax.grid(axis="y", alpha=0.15)
    axes[0].set_ylabel("Malicious class")
    axes[0].legend(loc="lower right", fontsize=8)
    if selected["protocol"].nunique() == 1:
        axes[1].remove()
    _save(fig, output / "model_comparison.png")
    lines = ["# Held-out experiment summary", "", "The positive class is malicious. Metrics use the validation-selected thresholds.", "",
             "| Protocol | Selected model | OOF F1 | Test F1 | Recall | False-positive rate |",
             "|---|---|---:|---:|---:|---:|"]
    for protocol, study in report["protocols"].items():
        model = next(item for item in study["models"] if item["model"] == study["selected_model"])
        held = model["test_selected"]
        lines.append(f"| {protocol} | {LABELS[model['model']]} | {model['validation_selected']['f1']:.4f} | "
                     f"{held['f1']:.4f} | {held['recall']:.4f} | {held['fpr']:.4f} |")
    (output / "summary.md").write_text("\n".join(lines) + "\n")
    return metrics
