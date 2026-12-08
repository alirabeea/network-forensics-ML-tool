"""Interactive views of saved, labeled evaluation and optimization results."""

from hashlib import sha256
import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from app import charts, research_workspace, training_data
from app.views import heading
from network_forensics.evaluation.baselines import NAMES as BASELINES, NOTE as BASELINE_NOTE, add_baselines, balanced_f1
from network_forensics.evaluation.performance import (
    PROFILE_NAMES, category, load_evaluation, normalized_matrix, pareto_front, trial_heatmap, trial_metric, validate,
)

RESULT_VIEWS = ("Overview", "Model Comparison", "Confusion Matrices", "Detection Curves", "Archived Cohort Comparison")
LABEL = {
    "accuracy": "Accuracy", "precision": "Precision", "recall": "Recall", "f1": "F1-score", "f2": "F2-score",
    "fpr": "False-positive rate", "fnr": "False-negative rate", "specificity": "Specificity",
    "balanced_accuracy": "Balanced accuracy", "mcc": "Matthews correlation", "average_precision": "Average precision",
    "roc_auc": "ROC AUC", "coverage": "Coverage", "tp": "TP", "fp": "FP", "tn": "TN", "fn": "FN",
    "abstained": "Abstentions", "n": "Covered rows", "threshold": "Threshold", "training_f1": "Training F1",
    "training_seconds": "Training time (s)", "inference_seconds": "Inference time (s)",
}
METRIC_HELP = {
    "accuracy": "Correct decisions among covered labeled flows.",
    "precision": "Share of flagged flows that were labeled malicious.",
    "recall": "Share of covered malicious flows flagged by the model.",
    "f1": "Harmonic mean of precision and recall.",
    "fpr": "Share of covered benign flows that were flagged.",
    "fnr": "Share of covered malicious flows the model missed.",
    "tp": "True positives are labeled malicious flows that were flagged.",
    "fp": "False positives are labeled benign flows that were flagged.",
    "tn": "True negatives are labeled benign flows that were unflagged.",
    "fn": "False negatives are labeled malicious flows that were unflagged.",
}
CORE = ("accuracy", "precision", "recall", "f1", "fpr", "fnr")
QUALITY = ("balanced_accuracy", "specificity", "mcc")
LABEL["balanced_f1"] = "F1 at 50% prevalence"
COUNT = ("tp", "fp", "tn", "fn")
COLORS = ("#65dcca", "#f5a66f", "#8fb1ff", "#e691b4", "#b3d387", "#c5aff3", "#83cada", "#e1ce83")
OUTCOMES = {"TP": "#68d4be", "FP": "#eeaa78", "TN": "#8daef2", "FN": "#ed8f9e"}
TRIAL_METRICS = (*CORE, *QUALITY, "average_precision", "roc_auc", "training_f1", "training_seconds", "inference_seconds")


@st.cache_data(show_spinner=False)
def cache_results(folder, revisions):
    data, trials = load_evaluation(folder)
    correction = read_optional(Path(folder) / "GENERALIZATION_CORRECTION.json")
    if correction:
        if correction["experiment"] != data["experiment"]:
            raise ValueError("Generalization correction refers to a different evaluation run.")
        data["cohorts"].update(correction["cohorts"])
        data["models"].update(correction["models"])
        trials["trials"].extend(correction["trials"])
        data["default_cohort"] = "diagnostic_rerun"
    expansion = read_optional(Path(folder) / "DATASET_EXPANSION.json")
    if expansion:
        if (expansion["schema"] != 1 or expansion["parent"] != data["experiment"]
                or expansion["policy_sha256"] != data["policy_sha256"]):
            raise ValueError("Dataset expansion refers to a different evaluation release.")
        for cohort in expansion["integrity"]["invalidated_cohorts"]:
            data["cohorts"].pop(cohort, None)
        data["cohorts"].update(expansion["cohorts"])
        data["models"].update(expansion["models"])
        trials["trials"].extend(expansion["raw_trials"])
        data["expansion"] = {key: value for key, value in expansion.items() if key not in {"cohorts", "models"}}
        data["expansion"]["fresh_sources"] = expansion["cohorts"]["expansion_fresh"]["provenance"]["sources"]
        learning = read_optional(Path(folder) / "ADAPTIVE_LEARNING.json")
        if learning and learning.get("schema") == 1:
            data["expansion"]["adaptive_learning"] = learning
        data["default_cohort"] = "expansion_fresh"
    adaptive = read_optional(Path(folder) / "ADAPTIVE_TRIALS.json")
    if adaptive and adaptive.get("schema") == 1:
        trials["trials"].extend({**row, "model": "adaptive-ensemble",
                                 "id": f"adaptive · {row['id']}"}
                                for row in adaptive["trials"])
    validate(data, trials)
    return add_baselines(data), trials


def source_status(data, model_root):
    try:
        return sha256((model_root / "ensemble.json").read_bytes()).hexdigest() == data["policy_sha256"]
    except OSError:
        return False


def percent(value, digits=2):
    if value is None or pd.isna(value):
        return "Unavailable"
    rounded = round(100 * value, digits)
    if 0 < value < 1 and rounded in (0, 100):
        rounded = round(100 * value, max(6, digits))
        if rounded == 0:
            return "<0.000001%"
        if rounded == 100:
            return ">99.999999%"
        return f"{rounded:.{max(6, digits)}f}%"
    return f"{rounded:.{digits}f}%"


def number(value, digits=4):
    return f"{value:.{digits}g}" if value is not None and not pd.isna(value) else "Unavailable"


def metric_row(model, profile):
    active = profile if profile in model["profiles"] else "Balanced"
    return {"profile": active, **model["profiles"][active], "balanced_f1": balanced_f1(model["profiles"][active]), "inference_seconds": model["inference_seconds"]}


def color_map(data):
    names = [data["recommended"], *sorted(set(data["models"]) - {data["recommended"]})]
    return {name: COLORS[i % len(COLORS)] for i, name in enumerate(names)}


def plot(fig, key, *, height=370):
    charts.layout(fig, height=height, left=64, legend=fig.layout.showlegend is not False)
    fig.update_layout(template="plotly_dark", margin=dict(t=34, b=53, r=25),
                      modebar=dict(color="#a6b6c8", activecolor="#71dbc4"))
    st.plotly_chart(fig, width="stretch", key=key, config={
        "displaylogo": False, "responsive": True, "toImageButtonOptions": {"filename": key, "scale": 3},
    })


def download(label, rows, name, *, csv=False):
    content = (pd.DataFrame(rows).to_csv(index=False) if csv else json.dumps(rows, indent=2, allow_nan=False))
    st.download_button(label, content, file_name=f"{name}.{'csv' if csv else 'json'}",
                       mime="text/csv" if csv else "application/json", key=f"download_{name}", width="stretch",
                       on_click="ignore")


def table(rows, columns=None, *, height="auto"):
    frame = pd.DataFrame(rows, columns=columns)
    if frame.empty:
        st.info("No measured values are available for this selection.")
        return
    options = {key: st.column_config.NumberColumn(LABEL[key], format="percent") for key in (*CORE, "specificity",
               "balanced_accuracy", "balanced_f1", "average_precision", "roc_auc", "coverage") if key in frame.columns}
    st.dataframe(frame, hide_index=True, width="stretch", height=height, column_config=options)


def bars(rows, metrics, colors, key, *, rates=True):
    fig = go.Figure()
    for name, entry in rows.items():
        fig.add_bar(name=name, x=[LABEL[key] for key in metrics], y=[entry.get(key) for key in metrics],
                    marker_color=colors[name], hovertemplate="%{x}: %{y:.3%}<extra>%{fullData.name}</extra>"
                    if rates else None)
    fig.update_layout(barmode="group")
    if rates:
        fig.update_yaxes(tickformat=".0%", range=[0, 1.04])
    plot(fig, key)


def matrix(name, row, key, as_percent=False):
    counts = normalized_matrix(row)
    values = normalized_matrix(row, percent=as_percent)
    fig = go.Figure(go.Heatmap(
        z=values, x=["Predicted benign", "Predicted malicious"], y=["Actual benign", "Actual malicious"],
        customdata=counts, colorscale=[[0, "#182438"], [1, "#398a95"]], showscale=False,
        hoverongaps=False,
        text=[[str(counts[i][j]) if value is None or not as_percent else f"{counts[i][j]:,} · {value:.1f}%"
               for j, value in enumerate(line)] for i, line in enumerate(values)],
        texttemplate="%{text}", textfont=dict(size=15),
        hovertemplate="%{y}<br>%{x}<br>%{customdata:,} flows<extra></extra>",
    ))
    fig.update_yaxes(autorange="reversed")
    plot(fig, key, height=290)
    st.caption(f"{name} · {row['n']:,} covered · {row['abstained']:,} abstentions")


def comparison_rows(cohort, names, profile):
    return {name: metric_row(cohort["results"][name], profile) for name in names}


def curve_plot(cohort, names, colors, kind, key):
    fig = go.Figure()
    for name in names:
        result = cohort["results"][name]["curve"]
        line = result.get(kind)
        if not line:
            continue
        row = cohort["results"][name]["profiles"]["Balanced"]
        measure = "average_precision" if kind == "pr" else "roc_auc"
        fig.add_scatter(x=line["x"], y=line["y"], name=f"{name} · {number(row.get(measure), 3)}",
                        mode="lines", line=dict(color=colors[name], shape="hv" if kind == "pr" else "linear"))
    if not fig.data:
        st.info("This curve requires scores for both benign and malicious samples.")
        return
    if kind == "roc":
        fig.add_scatter(x=[0, 1], y=[0, 1], mode="lines", name="Chance",
                        line={"color": "#61738c", "dash": "dot"})
    else:
        prevalence = cohort["classes"].get("1", 0) / cohort["rows"]
        fig.add_scatter(x=[0, 1], y=[prevalence, prevalence], mode="lines",
                        name=f"Cohort prevalence · {prevalence:.2%}", line={"color": "#a5b7ce", "dash": "dot"})
    fig.update_xaxes(title="Recall" if kind == "pr" else "False-positive rate", tickformat=".0%", range=[0, 1.02])
    fig.update_yaxes(title="Precision" if kind == "pr" else "True-positive rate", tickformat=".0%", range=[0, 1.02])
    plot(fig, key)


def overview(data, cohort, selected, names, profile, colors, active):
    model = cohort["results"][selected]
    row = metric_row(model, profile)
    exact = cohort.get("measured_details", {}).get("exact_scores", {}).get(selected)
    if key_warning := performance_warning(cohort, row):
        st.warning(key_warning)
    with st.container(border=True, key="perf_banner"):
        st.subheader(selected)
        marker = "Deployed release policy" if selected == data["recommended"] and active else data["models"][selected]["role"]
        st.caption(f"{marker} · {row['profile']} · Threshold {number(row['threshold'])} · {percent(row['coverage'])} coverage")
        if data["models"][selected]["artifact"] != data["policy_sha256"] and data["models"][selected]["role"] == "Unified ML":
            point = data["policy"]["profiles"][row["profile"]]
            st.markdown(point["rationale"])
            if not point["constraint_met"]:
                st.caption("The validation target was infeasible. This profile displays the selected fallback.")
        if exact:
            st.caption(f"Across all cutoffs on this cohort, the highest recall at 1% FPR or lower was "
                       f"{percent(exact['best_recall_at_1pct_fpr'])}. This is a diagnostic measurement.")
        st.caption(f"{cohort['rows']:,} labeled flows · {cohort['classes'].get('0', 0):,} benign · "
                   f"{cohort['classes'].get('1', 0):,} malicious")
    with st.container(key="perf_metrics"):
        for column, key in zip(st.columns(3), QUALITY, strict=True):
            column.metric(LABEL[key], number(row[key]) if key == "mcc" else percent(row[key]))
        for column, key in zip(st.columns(6), CORE, strict=True):
            column.metric(LABEL[key], percent(row[key]), help=METRIC_HELP[key] + " Unavailable when the relevant denominator is zero.")
        for column, key in zip(st.columns(4), COUNT, strict=True):
            column.metric(LABEL[key], f"{row[key]:,}", help=METRIC_HELP[key])
    left, right = st.columns(2)
    with left:
        st.subheader("Confusion matrix")
        matrix(selected, row, "overview-confusion", as_percent=True)
    with right:
        st.subheader("Precision–recall")
        curve_plot(cohort, [selected], colors, "pr", "overview-pr")
    st.subheader("Model and baseline comparison")
    baseline_names = [name for name in (*BASELINES, "Training majority", "Stratified random")
                      if name not in names and name in cohort["results"]]
    bars(comparison_rows(cohort, [*names, *baseline_names], profile),
         ("balanced_accuracy", "specificity", "recall"), colors, "overview-comparison")
    st.caption(baseline_note(cohort))


def performance_warning(cohort, row):
    excessive_fpr = row["fpr"] is not None and row["fpr"] > .01
    majority_accuracy = max(cohort["classes"].values(), default=0) / cohort["rows"] if cohort["rows"] else None
    both_classes = all(cohort["classes"].get(key, 0) for key in ("0", "1"))
    comparable = both_classes and row["coverage"] == 1
    majority_only = comparable and row["accuracy"] <= majority_accuracy
    messages = []
    if comparable and (majority_only or excessive_fpr):
        gap = row["accuracy"] - majority_accuracy
        messages.append(f"Majority-class accuracy is {majority_accuracy:.2%}. This model differs by "
                        f"{gap * 100:+.2f} percentage points.")
    if excessive_fpr:
        messages.append(f"This model flagged {row['fp']:,} of {row['fp'] + row['tn']:,} covered benign flows "
                        f"({row['fpr']:.2%}). The study’s 1% FPR target represents one false alert per 100 benign flows.")
    return " ".join(messages)


def baseline_note(cohort):
    if "Training majority" in cohort["results"]:
        return "Training majority and stratified random use CIC fitted prevalence. Random decisions are seeded. All controls cover every labeled flow."
    return BASELINE_NOTE


def comparison(cohort, names, profile, colors, recommended):
    rows = comparison_rows(cohort, names, profile)
    comparison_keys = (*CORE[:4], *COUNT, "fpr", "fnr", "specificity", "balanced_accuracy", "average_precision",
                       "roc_auc", "mcc", "balanced_f1", "coverage", "abstained", "inference_seconds")
    records = [{"Model": name, "Deployed": name == recommended, "Operating profile": row["profile"],
                **{key: row[key] for key in comparison_keys}} for name, row in rows.items()]
    table(records)
    st.caption(baseline_note(cohort) + " F1 at 50% prevalence gives the two covered classes equal weight using observed recall and FPR.")
    download("Download model comparison CSV", records, "model-comparison", csv=True)
    choice = st.selectbox("Comparison view", ["Core metrics", "Error rates", "Benign detection", "Metric ranking",
                                               "Accuracy and inference time", "Before and after", "Balanced accuracy", "Matthews correlation", "Specificity"])
    if choice == "Accuracy and inference time":
        measurable = {name: row for name, row in rows.items() if row["inference_seconds"] is not None}
        if not measurable:
            st.info("Timing is unavailable for these results.")
            return
        fig = go.Figure([go.Scatter(x=[row["inference_seconds"]], y=[row["accuracy"]],
                                   name=name, mode="markers", marker={"color": colors[name], "size": 12})
                         for name, row in measurable.items()])
        fig.update_xaxes(title="Inference time (seconds)", rangemode="tozero")
        fig.update_yaxes(title="Accuracy", range=[0, 1.03], tickformat=".0%")
        plot(fig, "accuracy-runtime")
    elif choice == "Metric ranking":
        chosen = st.selectbox("Ranking metric", CORE + ("balanced_accuracy", "average_precision", "roc_auc", "coverage"),
                              format_func=LABEL.get)
        order = sorted(((name, row[chosen]) for name, row in rows.items() if row[chosen] is not None),
                       key=lambda item: item[1], reverse=chosen not in {"fpr", "fnr"})
        fig = go.Figure(go.Bar(x=[entry[0] for entry in order], y=[entry[1] for entry in order],
                               marker_color=[colors[entry[0]] for entry in order]))
        fig.update_yaxes(title=LABEL[chosen], range=[0, 1.04], tickformat=".0%")
        plot(fig, "ranking")
    elif choice == "Before and after":
        pairs = {name: row for name, row in rows.items()
                 if name.startswith(("Prior ", "Optimized ", "Grouped "))}
        if len(pairs) < 2:
            st.info("Select an evaluation and models with both prior and optimized scores.")
        else:
            bars(pairs, ("balanced_accuracy", "specificity", "recall", "fpr", "f1"), colors, "before-after")
    elif choice == "Matthews correlation":
        bars(rows, ("mcc",), colors, "mcc-comparison", rates=False)
    else:
        metrics = {"Balanced accuracy": ("balanced_accuracy",), "Specificity": ("specificity",), "Core metrics": CORE[:4], "Error rates": ("fpr", "fnr"),
                   "Benign detection": ("specificity", "balanced_accuracy")}[choice]
        bars(rows, metrics, colors, "selected-comparison")


def confusion(cohort, selected, names, profile):
    st.caption("TN = benign left unflagged · FP = benign flagged · FN = malicious missed · TP = malicious flagged")
    left, right = st.columns(2)
    mode = left.radio("Matrix scale", ["Counts", "Row percentages"], horizontal=True)
    compare_name = right.selectbox("Compare with", ["None", *[name for name in names if name != selected]])
    selected_names = [selected] + ([compare_name] if compare_name != "None" else [])
    data = comparison_rows(cohort, selected_names, profile)
    for (name, row), column in zip(data.items(), st.columns(len(data)), strict=True):
        with column:
            matrix(name, row, "matrix-" + name, mode == "Row percentages")
    selected_counts = [option for option in st.multiselect("Show outcomes", [key.upper() for key in COUNT],
                                                           [key.upper() for key in COUNT])]
    fig = go.Figure([go.Bar(name=key, x=list(data), y=[entry[key.lower()] for entry in data.values()],
                           marker_color=OUTCOMES[key]) for key in selected_counts])
    fig.update_layout(barmode="stack", yaxis_title="Labeled flows")
    plot(fig, "confusion-counts")
    counts = [{"model": name, "profile": row["profile"], **{key: row[key] for key in COUNT}} for name, row in data.items()]
    download("Download confusion counts CSV", counts, "confusion-counts", csv=True)


def detection_curves(cohort, selected, names, colors):
    chart = st.selectbox("Detection chart", ["Precision–recall", "ROC", "Threshold tradeoffs", "False positives vs recall",
                                             "Score distributions", "Reliability"])
    if chart in {"Precision–recall", "ROC"}:
        curve_plot(cohort, names, colors, "pr" if chart == "Precision–recall" else "roc", "detection-curve")
    else:
        item = cohort["results"][selected]
        values = item["curve"]
        fig = go.Figure()
        if chart == "Score distributions" and (hist := values.get("histogram")):
            for name, color in zip(("benign", "malicious"), ("#8fb1ff", "#e69197"), strict=True):
                fig.add_bar(name=name.title(), x=[(lo+hi)/2 for lo, hi in zip(hist["bins"], hist["bins"][1:])],
                            width=.047, y=[count / sum(hist[name]) for count in hist[name]] if sum(hist[name]) else [],
                            customdata=hist[name], marker_color=color, opacity=.65,
                            hovertemplate="%{y:.2%} of class · %{customdata:,} flows<extra>%{fullData.name}</extra>")
            fig.update_layout(barmode="overlay", xaxis_title="Model score", yaxis_title="Fraction of class")
            fig.update_yaxes(tickformat=".0%")
        elif chart == "Reliability" and (rel := values.get("reliability")):
            fig.add_scatter(x=[v["score"] for v in rel["bins"]], y=[v["observed"] for v in rel["bins"]],
                            customdata=[v["n"] for v in rel["bins"]], mode="lines+markers", name=selected,
                            hovertemplate="Score %{x:.3f}<br>Observed %{y:.2%}<br>%{customdata} flows<extra></extra>")
            fig.add_scatter(x=[0, 1], y=[0, 1], mode="lines", name="Reference", line=dict(dash="dot"))
            fig.update_layout(xaxis_title="Mean score in bin", yaxis_title="Observed malicious fraction")
            st.caption(f"Brier score {number(rel['brier'])} · Expected calibration error {number(rel['ece'])}")
        elif chart in {"Threshold tradeoffs", "False positives vs recall"} and (sweep := values.get("thresholds")):
            if chart == "False positives vs recall":
                fig.add_scatter(x=[row["recall"] for row in sweep], y=[row["fpr"] for row in sweep],
                                customdata=[row["threshold"] for row in sweep], mode="lines+markers",
                                hovertemplate="Recall %{x:.2%}<br>FPR %{y:.2%}<br>Threshold %{customdata:.5f}<extra></extra>")
                fig.update_layout(xaxis_title="Recall", yaxis_title="False-positive rate")
            else:
                for index, key in enumerate(("precision", "recall", "f1", "fpr", "fnr")):
                    fig.add_scatter(name=LABEL[key], x=[row["threshold"] for row in sweep], y=[row[key] for row in sweep],
                                    mode="lines", line=dict(color=COLORS[index], shape="hv"))
                for profile, point in item["profiles"].items():
                    fig.add_vline(x=point["threshold"], line_dash="dot", line_color="#b8c5d7")
                fig.update_layout(xaxis_title="Decision threshold", yaxis_title="Measured rate")
                table([{"Operating profile": name, **{key: point[key] for key in ("threshold", *CORE, *COUNT)}}
                       for name, point in item["profiles"].items()])
            fig.update_yaxes(tickformat=".0%", range=[0, 1.03])
        if fig.data:
            plot(fig, "selected-detection-chart")
        else:
            st.info("Measured data for this view are unavailable for the selected model and cohort.")
    download("Download observed curve coordinates", {name: cohort["results"][name]["curve"] for name in names},
             "detection-curves")


def attack_performance(data, cohort, selected, names, colors):
    grouping = st.radio("Breakdown", ["Attack family", "Flow length", "Capture environment"], horizontal=True)
    key = {"Attack family": "by_attack", "Flow length": "by_length", "Capture environment": "by_capture"}[grouping]
    output = [{"Model": name, grouping: label, "Known malicious": row["malicious"], "Detected": row["tp"],
               "Missed": row["fn"], "Abstained": row["abstained"], "recall": row["recall"]}
              for name in names for label, row in cohort["results"][name][key].items()]
    if key == "by_capture":
        output = [dict(entry, **{metric: cohort["results"][entry["Model"]][key][entry[grouping]][metric]
                                 for metric in ("benign", "fp", "tn", "fpr", *QUALITY)})
                  for entry in output]
    table(output)
    if not output:
        return
    st.caption("Recall uses covered malicious samples. Support is shown separately. This breakdown uses each model's Balanced point.")
    frame = pd.DataFrame(output)
    if key == "by_capture":
        rates = frame.melt(id_vars=[grouping, "Model"], value_vars=["recall", "fpr"],
                           var_name="Metric", value_name="Rate")
        rates["Metric"] = rates["Metric"].map(LABEL)
        fig = px.bar(rates, x=grouping, y="Rate", color="Model", facet_col="Metric", barmode="group",
                     color_discrete_map=colors)
        fig.update_yaxes(tickformat=".0%", range=[0, 1.04])
        plot(fig, "capture-rates")
    fig = px.bar(frame, x=grouping, y="recall", color="Model", barmode="group", color_discrete_map=colors,
                 hover_data=["Known malicious", "Detected", "Missed", "Abstained"])
    fig.update_yaxes(range=[0, 1.04], tickformat=".0%")
    plot(fig, "attack-recall")
    primary = frame[frame["Model"] == selected]
    fig = px.bar(primary, x=grouping, y=["Detected", "Missed"], color_discrete_sequence=[OUTCOMES["TP"], OUTCOMES["FN"]])
    fig.update_yaxes(title="Labeled malicious flows")
    plot(fig, "attack-counts")
    download("Download breakdown CSV", output, "attack-breakdown", csv=True)


def generalization(data, trials, selected, cohort):
    st.subheader("Performance by evaluation protocol")
    entries = [{"Evaluation": item["label"], "Protocol": cohort_protocol(key, item), "Rows": item["rows"],
                **{key: item["results"][selected]["profiles"]["Balanced"][key] for key in (*CORE, "coverage")}}
               for key, item in data["cohorts"].items() if selected in item["results"]]
    table(entries)
    if entries:
        fig = px.bar(entries, x="Evaluation", y=["recall", "f1", "fpr"], barmode="group",
                     hover_data=["Protocol", "Rows"], color_discrete_sequence=COLORS)
        fig.update_yaxes(tickformat=".0%", range=[0, 1.03])
        plot(fig, "generalization-by-protocol")
    st.caption("Cohorts differ in class mix and how flows were separated. Compare models within a cohort before comparing across evaluations.")
    winners = [row for row in trials["trials"] if row["selected"] and row.get("folds")]
    if winners:
        index = {row["id"]: row for row in winners}
        chosen = st.selectbox("Selected configuration by fold", list(index),
                              format_func=lambda key: f"{index[key]['estimator']} · {key}")
        trial = index[chosen]
        scored = [{"Fold": f"Fold {fold['fold']}", "Partition": label, "F1": fold[label.lower()]["f1"],
                   "Rows": fold[label.lower()]["n"]} for fold in trial["folds"]
                  for label in ("Training", "Validation") if label.lower() in fold]
        fig = px.bar(scored, x="Fold", y="F1", color="Partition", barmode="group", hover_data=["Rows"],
                     color_discrete_map={"Training": COLORS[1], "Validation": COLORS[0]})
        fig.update_yaxes(tickformat=".0%", range=[0, 1.03])
        plot(fig, "fold-comparison")
        stats = [row for row in winners if (row["protocol"] == trial["protocol"] and row.get("mean_validation"))]
        fig = go.Figure()
        for key, color in (("mean_train", COLORS[1]), ("mean_validation", COLORS[0])):
            fig.add_bar(name="Training" if key == "mean_train" else "Validation", x=[row["estimator"] for row in stats],
                        y=[row[key]["f1"]["mean"] for row in stats],
                        error_y={"type": "data", "array": [row[key]["f1"]["std"] for row in stats]},
                        marker_color=color)
        fig.update_layout(barmode="group", yaxis_title="Mean F1 ± fold SD")
        fig.update_yaxes(tickformat=".0%", range=[0, 1.1])
        plot(fig, "cv-mean-and-sd")
        download("Download fold scores", trial["folds"], "training-validation-folds")


def efficiency(data, trials, cohort, names, profile, colors, folder):
    rows = comparison_rows(cohort, names, profile)
    timing = [{"Model": name, "inference_seconds": row["inference_seconds"], "n": row["n"],
               "abstained": row["abstained"], "coverage": row["coverage"]} for name, row in rows.items()]
    table(timing)
    measured = [row for row in timing if row["inference_seconds"] is not None]
    if measured:
        fig = px.bar(measured, x="Model", y="inference_seconds", color="Model", color_discrete_map=colors,
                     hover_data=["n", "abstained"])
        plot(fig, "inference-efficiency")
    chosen = [{"Trial": row["id"], "Model": row["estimator"], "training_seconds": row["training_seconds"],
               "inference_seconds": row["inference_seconds"]} for row in trials["trials"]
              if row.get("selected") and row.get("training_seconds") is not None]
    if chosen:
        fig = px.bar(chosen, x="Trial", y="training_seconds", color="Model")
        plot(fig, "trial-training-runtime")
    weights = [{"Scope": branch["scope"], "Component": key, "Weight": weight}
               for branch in data["policy"]["branches"]
               for key, weight in zip(branch["inputs"], branch.get("weights", []))]
    if weights:
        st.subheader("Deployed vote weights")
        st.caption("A model contributes its weight only when it crosses its own threshold. These are decision weights.")
        table(weights)
    diagnostic = read_optional(folder / "FINAL_REPLAYS.json")
    if diagnostic:
        raw = [{"Capture": row["filename"], "Packets": row["packets"], "Flows": row["flows"],
                "Scan time (s)": row["analysis_seconds"], "Packets/s": row["packets"]/row["analysis_seconds"]}
               for row in diagnostic.get("diagnostics", []) if row["analysis_seconds"] > 0]
        if raw:
            st.subheader("Measured capture processing")
            table(raw)
    with st.expander("Feature importance and agreement"):
        extras = cohort.get("measured_details", {})
        if extras.get("importance"):
            plot(px.bar(extras["importance"], x="drop", y="feature", orientation="h"),
                 "measured-feature-importance")
        else:
            st.caption("Permutation importance is unavailable for this model version and cohort.")
        paired = {(row["first"], row["second"]): row for row in extras.get("agreement", [])}
        compared = [name for name in names if (name, name) in paired]
        if compared:
            matrix_rows = [[paired.get((x, y), paired.get((y, x), {})) for x in compared] for y in compared]
            fig = go.Figure(go.Heatmap(
                x=compared, y=compared, z=[[cell["agreement"] for cell in row] for row in matrix_rows],
                customdata=[[cell["covered"] for cell in row] for row in matrix_rows], zmin=0, zmax=1,
                colorscale="Teal", colorbar={"tickformat": ".0%"}, hoverongaps=False,
                hovertemplate="%{x}<br>%{y}<br>Agreement %{z:.2%}<br>Shared rows %{customdata:,}<extra></extra>",
            ))
            st.caption("Agreement uses shared covered samples and each model’s Balanced threshold.")
            plot(fig, "model-agreement")
        else:
            st.caption("Paired model agreement is unavailable for these selections.")


def dataset_analysis(cohort, key, data):
    audit = cohort["audit"]
    st.caption(f"{cohort['rows']:,} labeled flows · {audit['duplicates']:,} duplicate feature fingerprints beyond the first.")
    counts = [{"Class": "Benign" if code == "0" else "Malicious", "Flows": value}
              for code, value in cohort["classes"].items()]
    left, right = st.columns(2)
    with left:
        fig = px.bar(counts, x="Class", y="Flows", color="Class",
                     color_discrete_map={"Benign": "#8fb1ff", "Malicious": "#ed8f9e"})
        plot(fig, "dataset-class-count", height=320)
    with right:
        frame = [{"Attack family": key, "Flows": value} for key, value in audit["families"].items()]
        if frame:
            fig = px.bar(sorted(frame, key=lambda row: row["Flows"]), x="Flows", y="Attack family", orientation="h")
            plot(fig, "dataset-attack-family", height=320)
        else:
            st.info("The cohort has no labeled attack families.")
    if audit["groups"]:
        st.subheader("Capture and scenario groups")
        table(audit["groups"])
    for title, source, grouping in (("Packet-count distribution", audit["packet_sizes"], "Flow length"),
                                     ("Protocol distribution", audit["protocol"], "Protocol")):
        st.subheader(title)
        if grouping == "Protocol":
            entries = [{"Protocol": str(protocol), "Class": "Benign" if label == "0" else "Malicious", "Flows": value}
                       for label, protocols in source.items() for protocol, value in protocols.items()]
        else:
            entries = [{"Flow length": name, "Class": "Benign" if label == "0" else "Malicious", "Flows": value}
                       for name, labels in source.items() for label, value in labels.items()]
        if entries:
            fig = px.bar(entries, x=grouping, y="Flows", color="Class", barmode="group",
                         color_discrete_map={"Benign": "#8fb1ff", "Malicious": "#ed8f9e"})
            plot(fig, "dataset-" + grouping.lower())
    if audit.get("feature_coverage"):
        with st.expander("Feature availability"):
            table([{"Feature": name, "coverage": ratio} for name, ratio in audit["feature_coverage"].items()])
    with st.expander("Provenance and partition sizes"):
        development = data["training"]["audit"]["rows"]
        st.caption(f"Development rows {development:,} · This evaluation {cohort['rows']:,}")
        st.json(cohort["provenance"], expanded=False)
    download("Download dataset aggregate data", {"data": audit, "provenance": cohort["provenance"]}, "dataset-" + key)


def read_optional(path):
    try:
        return json.loads(path.read_text())
    except (ValueError, OSError):
        return {}


def cohort_protocol(key, cohort):
    return "Previously inspected diagnostic replay" if key == "independent" else cohort["protocol"]


def render(folder, model_root):
    from app import performance_search
    import sys

    heading("Model Performance", "Explore the experiments, capture evidence, and research findings.")
    try:
        research = research_workspace.load(folder, model_root)
    except (OSError, ValueError, KeyError) as error:
        st.warning(f"Presentation evidence is unavailable. {error}")
        research = None
    if research and st.toggle("Presentation Mode", key="presentation_mode",
                              help="Show an isolated 16:9 panel with image and data downloads."):
        research_workspace.present(research)
        return
    section = st.selectbox("Research section", research_workspace.SECTIONS, key="research_section")
    if research and section == "Research Overview":
        if research.files.get("custom_model_directory"):
            st.caption("The archive describes the published release. This instance uses a custom model directory.")
        research_workspace.overview(research, folder)
        return
    if research and section in research_workspace.VISUALS:
        research_workspace.show(research, section)
        return
    if research and section == "Ensemble Evolution":
        research_workspace.display(research, "evolution")
        adaptive_view(folder, model_root)
        return
    try:
        paths = [folder / name for name in ("FINAL_EVALUATION.json", "FINAL_TRIALS.json")]
        paths.extend(folder / name for name in ("GENERALIZATION_CORRECTION.json", "DATASET_EXPANSION.json",
                                                "ADAPTIVE_TRIALS.json", "ADAPTIVE_LEARNING.json")
                     if (folder / name).is_file())
        data, trials = cache_results(str(folder), tuple(path.stat().st_mtime_ns for path in paths))
    except (OSError, ValueError):
        st.warning("Evaluation results are unavailable. Restore FINAL_EVALUATION.json and FINAL_TRIALS.json "
                   "from the project release. Capture scanning is still available.")
        return
    active = source_status(data, model_root)
    if not active:
        st.warning("The loaded ensemble differs from the evaluated release. These results describe the saved research run.")
    if section == "Datasets and Preprocessing":
        choice = st.radio("Dataset research view", ["Training Data", "Dataset Analysis"], horizontal=True)
        if choice == "Training Data":
            training_data.render(data.get("expansion"), sys.modules[__name__])
            return
    if section == "Training Size and Learning Curves":
        if data.get("expansion"):
            training_data.learning(data["expansion"], sys.modules[__name__])
        return
    if section == "Hyperparameter Optimization":
        performance_search.render(trials, sys.modules[__name__], read_optional(model_root / "ensemble.json"))
        return
    if section == "Model Performance":
        view = st.radio("Performance view", RESULT_VIEWS, horizontal=True, key="performance_section")
        if view == "Archived Cohort Comparison" and research:
            variant, normalized = research_workspace.controls("performance")
            research_workspace.display(research, "performance", variant=variant, normalized=normalized)
            return
    default = data["default_cohort"]
    cohort_keys = [default, *[key for key in data["cohorts"] if key != default]]
    with st.expander("Evaluation Details"):
        key = st.selectbox("Evaluation dataset and protocol", cohort_keys,
                           format_func=lambda value: f"{data['cohorts'][value]['label']} · {cohort_protocol(value, data['cohorts'][value])}")
        cohort = data["cohorts"][key]
        available = list(cohort["results"])
        if not available:
            st.info("No evaluated models are available for this cohort.")
            return
        recommended = data["recommended"]
        ordered = sorted(available, key=lambda value: (value != recommended, value))
        selected = st.selectbox("Primary model", ordered, key=f"perf_primary_{key}")
        peers = [name for name in ordered if name != selected]
        defaults = sorted((name for name in peers if name.startswith(("Prior weighted", "Optimized ", "Grouped ", "Capture-balanced "))),
                          key=lambda name: (not name.endswith("ensemble"), name))
        comparison_names = st.multiselect("Comparison models", peers, default=(defaults or peers)[:3],
                                         key=f"perf_peers_{key}_{selected}")
        options = [name for name in PROFILE_NAMES if name in cohort["results"][selected]["profiles"]]
        profile = st.selectbox("Evaluation operating profile", options, key=f"perf_profile_{key}_{selected}")
        st.caption("Models without the selected profile retain their recorded Balanced threshold. Table rows identify the point used.")
        download("Download evaluation JSON", cohort, "evaluation-" + key)
    with st.container(border=True, key="performance_toolbar"):
        if section != "Model Performance":
            view = {"Attack and Protocol Performance": "Attack Performance",
                    "Generalization and Independent Evaluation": "Training and Generalization",
                    "Efficiency and Runtime": "Efficiency and Explainability",
                    "Datasets and Preprocessing": "Dataset Analysis"}.get(section, "Overview")
        st.caption(f"{cohort['label']} · {cohort_protocol(key, cohort)} · {cohort['rows']:,} labeled flows")
    if key in {"independent", "diagnostic_rerun"}:
        st.caption("Kenjiro and Somfy were inspected during the prior release evaluation. This cohort is diagnostic data.")
    names = list(dict.fromkeys([selected, *comparison_names]))
    colors = color_map(data)
    baseline_names = tuple(name for name in (*BASELINES, "Training majority", "Stratified random") if name in cohort["results"])
    if view == "Overview":
        overview(data, cohort, selected, names, profile, colors, active)
    elif view == "Model Comparison":
        comparison(cohort, list(dict.fromkeys([*names, *baseline_names])), profile, colors, data["recommended"])
    elif view == "Confusion Matrices":
        confusion(cohort, selected, names, profile)
    elif view == "Detection Curves":
        detection_curves(cohort, selected, names, colors)
    elif view == "Attack Performance":
        attack_performance(data, cohort, selected, names, colors)
    elif view == "Training and Generalization":
        generalization(data, trials, selected, cohort)
    elif view == "Efficiency and Explainability":
        efficiency(data, trials, cohort, names, profile, colors, folder)
    else:
        dataset_analysis(cohort, key, data)
    if cohort["rows"]:
        classes = cohort["classes"]
        fig = go.Figure(go.Bar(x=["Benign", "Malicious"], y=[classes.get("0", 0), classes.get("1", 0)],
                               marker_color=[COLORS[2], COLORS[3]]))
        fig.update_yaxes(title="Labeled flows")
        with st.expander("Actual class distribution"):
            plot(fig, "actual-class-distribution", height=270)


@st.cache_data(show_spinner=False)
def adaptive_results(path, revision):
    return read_optional(Path(path))


def adaptive_view(folder, model_root):
    artifact = folder / "ADAPTIVE_ENSEMBLE.json"
    try:
        run = adaptive_results(str(artifact), artifact.stat().st_mtime_ns)
        if run.get("schema") != 1:
            raise ValueError("Unknown experiment version.")
        frozen = run["frozen"]
        selected = run["selected_policy"]
        candidate = model_root / "ensemble-adaptive.json"
        if sha256(candidate.read_bytes()).hexdigest() != frozen["policy_sha256"]:
            raise ValueError("Candidate digest does not match the experiment.")
        evaluation = run["independent"]
    except (OSError, ValueError, AttributeError, KeyError):
        st.warning("Adaptive ensemble results are unavailable. Restore the matching experiment and policy files.")
        return
    st.subheader("Adaptive ensemble research")
    st.caption(f"{selected['version']} · Research candidate · {run['deployment']}.")
    st.caption(frozen["selection_rule"])
    st.caption(frozen["promotion_rule"])
    st.info(evaluation["qualification"])
    history = st.radio("Adaptive evaluation set", ["Reserved evaluation", "Historical diagnostic"], horizontal=True)
    cohort = evaluation if history == "Reserved evaluation" else run["historical"]
    results = cohort["results"]
    release = run["historical"]["release_name"]
    names = st.multiselect("Show measured configurations", list(results),
                           default=[release, "Adaptive ensemble", "Capture-balanced Histogram Gradient Boosting"])
    summary = []
    for key in names:
        entry = results[key]
        summary.append({"Model": key, **entry["profiles"]["Balanced"],
                        "Macro family recall": entry["macro_family_recall"], "Capture-average FPR": entry["capture_fpr"],
                        "Capture-average recall": entry["capture_recall"]})
    if summary:
        columns = ["Model", "balanced_accuracy", "mcc", "recall", "fpr", "tp", "fp", "tn", "fn",
                   "Macro family recall", "Capture-average FPR"]
        displayed = pd.DataFrame(summary, columns=columns).rename(columns=LABEL)
        rates = [LABEL[key] for key in ("balanced_accuracy", "recall", "fpr")] + [
            "Macro family recall", "Capture-average FPR",
        ]
        displayed[rates] = displayed[rates] * 100
        st.dataframe(displayed, hide_index=True, width="stretch", column_config={
            key: st.column_config.NumberColumn(key, format="%.4f%%") for key in rates
        })
        frame = pd.DataFrame(summary).rename(columns=LABEL)
        fig = px.bar(frame, x="Model", y=["Balanced accuracy", "Recall", "Specificity"], barmode="group",
                     labels={"variable": "Metric", "value": "Rate"}, color_discrete_sequence=COLORS)
        fig.update_yaxes(range=[0, 1.04], tickformat=".0%")
        plot(fig, "adaptive-metrics")
    families = [{"Model": key, "Behavior": family, "Recall": value["recall"], "Support": value["malicious"],
                 "Detected": value["tp"], "Missed": value["fn"]} for key in names
                for family, value in results[key]["by_attack"].items()]
    if families:
        fig = px.bar(families, x="Behavior", y="Recall", color="Model", barmode="group",
                     hover_data=["Support", "Detected", "Missed"], color_discrete_sequence=COLORS)
        fig.update_yaxes(range=[0, 1.04], tickformat=".0%")
        plot(fig, "adaptive-family-recall")
        with st.expander("Attack-family support and exact outcomes"):
            table(families)
    with st.expander("Measured threshold tradeoffs"):
        st.caption("These thresholds describe the selected evaluation cohort. Policy selection used development folds.")
        model = st.selectbox("Threshold curve model", list(results), index=list(results).index("Adaptive ensemble"))
        rows = results[model]["curve"].get("thresholds", [])
        if rows:
            values = pd.DataFrame(rows)
            benign = values["tn"] + values["fp"]
            values["Balanced accuracy"] = (values["recall"] + values["tn"].div(benign.where(benign > 0))) / 2
            fig = px.line(values.rename(columns=LABEL), x="Threshold",
                          y=["F1-score", "Balanced accuracy", "False-positive rate"],
                          line_shape="hv", labels={"variable": "Metric", "value": "Rate"},
                          color_discrete_sequence=COLORS)
            fig.add_vline(x=results[model]["profiles"]["Balanced"]["threshold"], line_dash="dot")
            fig.update_yaxes(tickformat=".0%", range=[0, 1.04])
            plot(fig, "adaptive-thresholds")
    with st.expander("Policy components and capture-level results"):
        table([{"Component": key, "Role": item["role"], "Base threshold": item["threshold"],
                "Feature schema": item["feature_schema"], "Artifact SHA-256": item["sha256"]}
               for key, item in selected["registry"].items()])
        by_capture = [{"Model": key, "Capture": label, **row} for key in names
                      for label, row in results[key]["by_capture"].items()]
        table(by_capture, ["Model", "Capture", "recall", "fpr", "balanced_accuracy", "tp", "fp", "tn", "fn"])
    if history == "Historical diagnostic":
        with st.expander("Component complementarity"):
            pairs = cohort["complementarity"]
            slice_type = st.selectbox("Compare by", list(dict.fromkeys(row["slice"] for row in pairs)))
            st.dataframe([row for row in pairs if row["slice"] == slice_type], hide_index=True)
    with st.expander("Source provenance and model inventory"):
        st.json(evaluation["sources"], expanded=False)
        st.caption(f"{len(run['inventory'])} unique serialized artifacts. Copied artifacts share an entry.")
    download("Download adaptive evaluation", run, "adaptive-ensemble-evaluation")
