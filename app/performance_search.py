"""Explore observed optimization trials without extrapolating untested settings."""

import json
import math

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from network_forensics.evaluation.performance import category, pareto_front, trial_heatmap, trial_metric


def observed_trials(rows, parameter, metric, group=None):
    return [{"Trial": row["id"], "Selected": "Selected" if row["selected"] else "Evaluated",
             "Parameter": row["parameters"][parameter], "Metric": trial_metric(row, metric),
             "Group": category(row["parameters"].get(group)) if group else "All configurations",
             "Parameters": json.dumps(row["parameters"], sort_keys=True), "Rank": row.get("rank")}
            for row in rows if parameter in row["parameters"] and trial_metric(row, metric) is not None]


def trial_rows(rows, metrics):
    return [{"Trial": row["id"], "Rank": row.get("rank"), "Status": row["status"], "Selected": row["selected"],
             "Parameters": json.dumps(row["parameters"], sort_keys=True), **{key: trial_metric(row, key) for key in metrics},
             "Fold F1 mean": row.get("mean_validation", {}).get("f1", {}).get("mean"),
             "Fold F1 SD": row.get("mean_validation", {}).get("f1", {}).get("std"),
             "Reason": row.get("reason")} for row in rows]


def filters(rows, parameters):
    with st.expander("Filter tested configurations"):
        param = st.radio("Filter by hyperparameter", [None, *parameters], horizontal=True,
                         format_func=lambda value: value or "All trials")
        if param is None:
            return rows
        possible = list(dict.fromkeys(category(row["parameters"][param]) for row in rows if param in row["parameters"]))
        choice = st.radio("Filter value", [None, *possible], horizontal=True, format_func=lambda value: value or "Any value")
        return rows if choice is None else [row for row in rows if param in row["parameters"]
                                            and category(row["parameters"][param]) == choice]


def render(artifact, ui, deployed):
    available = artifact["trials"]
    protocols = sorted({row["protocol"] for row in available}, key=lambda name: (name != "grouped", name))
    if not protocols:
        st.info("No trial history was published for this evaluation.")
        return
    with st.container(border=True, key="trial_toolbar"):
        left, right = st.columns(2)
    protocol = left.selectbox("Search protocol", protocols, format_func=lambda entry: entry.title())
    class_names = {row["model"]: row["estimator"] for row in available if row["protocol"] == protocol}
    models = sorted(class_names, key=lambda entry: (entry != "ensemble", class_names[entry]))
    model = right.selectbox("Optimization model", models, format_func=class_names.get)
    original = [row for row in available if row["model"] == model and row["protocol"] == protocol]
    winner = next((row for row in original if row.get("selected")), None)
    complete = sum(row["status"] == "complete" for row in original)
    with st.expander("Selection objective and deployed policy"):
        st.caption(artifact["method"])
        if deployed:
            st.caption(f"Deployed ensemble · {deployed['name'].replace('_', ' ')}")
            profiles = deployed.get("profiles") or {"Balanced": {"threshold": deployed["threshold"]}}
            ui.table([{"Configuration": name, "Threshold": point["threshold"]} for name, point in profiles.items()])
        else:
            st.caption("The deployed ensemble configuration is unavailable.")
    if protocol.startswith("Adaptive ensemble"):
        st.caption("Selection favors trials meeting pooled recall and FPR goals, then ranks capture-balanced accuracy, "
                   "Matthews correlation and F1. The selected trial remains research-only. The trial table is sorted by validation rank.")
    elif protocol == "generalization":
        st.caption("Selection first requires 80% recall and at most 1% FPR where feasible, then ranks by "
                   "pooled balanced accuracy, Matthews correlation, and FPR. These are development measurements.")
    else:
        st.caption("Historical selection used the aspiration constraints when feasible, then pooled validation F1, recall and FPR. "
                   "Mean fold scores give equal weight to folds.")
    if winner:
        val = winner.get("validation", {})
        columns = st.columns(4)
        columns[0].metric("Best tested trial", f"#{winner['order']:02d}", help=winner["id"])
        columns[1].metric("Validation F1", ui.percent(val.get("f1")))
        columns[2].metric("Completed trials", f"{complete} / {len(original)}")
        columns[3].metric("Incomplete or failed", len(original)-complete)
        st.caption(f"{winner['id']} · Recall {ui.percent(val.get('recall'))} · Precision {ui.percent(val.get('precision'))} · "
                   f"FPR {ui.percent(val.get('fpr'))} · Fit time {ui.number(winner.get('training_seconds'))} seconds "
                   f"· {len(winner.get('folds', []))} recorded folds")
        with st.expander("Selected configuration"):
            ui.table([{"Parameter": key, "Value": category(value)} for key, value in winner["parameters"].items()])
            if winner.get("branches"):
                st.json(winner["branches"], expanded=False)
    parameters = sorted({key for row in original for key in row["parameters"]})
    varied = [key for key in parameters if len({category(row["parameters"][key]) for row in original
                                                if key in row["parameters"]}) > 1]
    parameters = varied or parameters
    metric_options = [key for key in ("f1", *[entry for entry in ui.TRIAL_METRICS if entry != "f1"])
                      if any(trial_metric(row, key) is not None for row in original)]
    entries = trial_rows(original, metric_options)
    rows = filters(original, parameters)
    view = st.radio("Optimization view", ["Hyperparameter X–Y", "Two-parameter heatmap", "Validation tradeoffs",
                                          "Training vs validation", "Controlled sweep", "Search history", "Parallel coordinates", "Trial table"],
                    horizontal=True, key="search_visual")
    if not rows or not metric_options:
        st.info("No measured trials match these settings.")
    elif view == "Hyperparameter X–Y":
        scatter(rows, parameters, metric_options, ui, f"{protocol}_{model}")
    elif view == "Two-parameter heatmap":
        heatmap(rows, parameters, metric_options, ui, f"{protocol}_{model}")
    elif view == "Validation tradeoffs":
        tradeoff(rows, metric_options, ui)
    elif view == "Training vs validation":
        training_gap(rows, parameters, ui)
    elif view == "Controlled sweep":
        controlled_sweep(rows, parameters, metric_options, ui)
    elif view == "Search history":
        history(rows, ui)
    elif view == "Parallel coordinates":
        parallel(rows, parameters, metric_options, ui)
    else:
        ui.table(trial_rows(rows, metric_options), height=480)
    columns = st.columns(3)
    with columns[0]:
        ui.download("Trial table CSV", entries, "optimization-trials", csv=True)
    with columns[1]:
        ui.download("Full trials and folds JSON", original, "optimization-folds")
    with columns[2]:
        ui.download("Selected configuration JSON", winner, "optimization-selected")


def scatter(rows, parameters, metrics, ui, key):
    left, middle, right = st.columns(3)
    x = left.selectbox("X-axis hyperparameter", parameters, key=f"xy_x_{key}")
    y = middle.selectbox("Y-axis metric", metrics, format_func=ui.LABEL.get, key=f"xy_y_{key}")
    group = right.selectbox("Color by parameter", [None, *[p for p in parameters if p != x]],
                            format_func=lambda value: value or "No grouping")
    points = observed_trials(rows, x, y, group)
    if not points:
        st.info("This metric has no measurements for the selected parameter.")
        return
    numeric = all(type(row["Parameter"]) in {int, float} for row in points)
    if not numeric:
        for row in points:
            row["Parameter"] = category(row["Parameter"])
    frame = pd.DataFrame(points)
    fig = px.scatter(frame, x="Parameter", y="Metric", color="Group" if group else "Selected", symbol="Selected",
                     hover_data=["Trial", "Parameters", "Rank"], log_x=numeric and x in {"C", "learning_rate"}
                     and frame["Parameter"].gt(0).all(), color_discrete_sequence=ui.COLORS,
                     symbol_map={"Evaluated": "circle", "Selected": "diamond"})
    fig.update_traces(marker_size=11)
    fig.update_layout(xaxis_title=x, yaxis_title=ui.LABEL[y])
    if y not in {"training_seconds", "inference_seconds", "mcc"}:
        fig.update_yaxes(tickformat=".0%", range=[0, 1.04])
    ui.plot(fig, "hyperparameter-xy")
    st.caption("Each mark is one tested configuration. Other settings may vary between marks.")
    stats = frame.groupby("Parameter", sort=False)["Metric"].agg(["size", "mean", "median", "std", "min", "max"]).reset_index()
    with st.expander("Observed values aggregated by parameter"):
        ui.table(stats)
    ui.download("Download X–Y graph data", points, "hyperparameter-xy")


def controlled_sweep(rows, parameters, metrics, ui):
    left, right = st.columns(2)
    parameter = left.selectbox("Swept hyperparameter", parameters)
    metric = right.selectbox("Sweep metric", metrics, format_func=ui.LABEL.get)
    groups = {}
    for row in rows:
        value = row["parameters"].get(parameter)
        score = trial_metric(row, metric)
        if type(value) not in {int, float} or score is None:
            continue
        fixed = {key: val for key, val in row["parameters"].items() if key != parameter}
        identity = json.dumps(fixed, sort_keys=True)
        groups.setdefault(identity, []).append((value, score, row["id"]))
    eligible = [key for key, points in groups.items() if len({point[0] for point in points}) > 1]
    if not eligible:
        st.info("No trials varied this numeric parameter while holding every other recorded parameter fixed.")
        return
    key = st.selectbox("Fixed parameter configuration", eligible)
    points = sorted(groups[key])
    x, y, ids = zip(*points)
    figure = go.Figure(go.Scatter(x=x, y=y, text=ids, mode="lines+markers", line_color=ui.COLORS[0],
                                  hovertemplate="%{text}<br>%{x}<br>%{y:.5g}<extra></extra>"))
    figure.update_layout(xaxis_title=parameter, yaxis_title=ui.LABEL[metric], showlegend=False)
    ui.plot(figure, "controlled-parameter-sweep")
    st.caption("Points are measured trials. The line connects adjacent tested settings.")
    ui.download("Download controlled sweep data", [{"Trial": trial, parameter: value, metric: score}
                                                   for value, score, trial in points], "controlled-sweep", csv=True)


def heatmap(rows, parameters, metrics, ui, key):
    if len(parameters) < 2:
        st.info("At least two recorded parameters are required for a heatmap.")
        return
    left, middle, right = st.columns(3)
    x = left.selectbox("Horizontal parameter", parameters, key=f"heatmap_x_{key}")
    y = middle.selectbox("Vertical parameter", [p for p in parameters if p != x], key=f"heatmap_y_{key}_{x}")
    target = right.selectbox("Color metric", metrics, format_func=ui.LABEL.get, key=f"heatmap_metric_{key}")
    xs, ys, cells = trial_heatmap(rows, x, y, target)
    matrix = [[cell["mean"] for cell in cells if cell["y"] == label] for label in ys]
    hover = [[[cell["count"], cell["std"], cell["min"], cell["max"]] for cell in cells if cell["y"] == label]
             for label in ys]
    fig = go.Figure(go.Heatmap(z=matrix, x=xs, y=ys, colorscale="Teal", customdata=hover, hoverongaps=False,
                              hovertemplate="%{x} × %{y}<br>Mean %{z:.4f}<br>Trials %{customdata[0]}"
                              "<br>SD %{customdata[1]:.4f}<br>Range %{customdata[2]:.4f}–%{customdata[3]:.4f}<extra></extra>"))
    tested = [cell for cell in cells if cell["mean"] is not None]
    if tested:
        reverse = target in {"fpr", "fnr", "inference_seconds", "training_seconds"}
        best = (min if reverse else max)(tested, key=lambda cell: cell["mean"])
        fig.add_scatter(x=[best["x"]], y=[best["y"]], mode="markers", name="Best observed cell mean",
                        marker={"symbol": "diamond-open", "size": 26, "color": "#f3bd80", "line": {"width": 2}})
        selected = next((row for row in rows if row["selected"] and x in row["parameters"] and y in row["parameters"]
                         and trial_metric(row, target) is not None), None)
        if selected:
            param = selected["parameters"]
            fig.add_scatter(x=[category(param[x])], y=[category(param[y])], name="Selected trial",
                            mode="markers", marker={"symbol": "circle-open", "size": 16, "color": "#f1f6ff"})
    fig.update_xaxes(title=x, type="category")
    fig.update_yaxes(title=y, type="category")
    ui.plot(fig, "hyperparameter-heatmap")
    st.caption("Blank cells have no recorded measurements. Colors show means across contributing configurations.")
    ui.download("Download heatmap cell data", cells, "hyperparameter-heatmap")


def tradeoff(rows, metrics, ui):
    axes = [("fpr", "recall"), ("fpr", "f1"),
            ("specificity", "recall"), ("inference_seconds", "mcc"), ("precision", "recall"), ("training_seconds", "f1"),
            ("inference_seconds", "f1"), ("accuracy", "f1")]
    if not (available := [item for item in axes if set(item) <= set(metrics)]):
        st.info("There are no comparable trial measurements for these tradeoffs.")
        return
    x, y = st.selectbox("Trial tradeoff", available, format_func=lambda pair: f"{ui.LABEL[pair[0]]} vs {ui.LABEL[pair[1]]}")
    frontier = pareto_front(rows, x, y, maximize_x=x in {"specificity", "precision", "accuracy"})
    points = [{"Trial": row["id"], "X": trial_metric(row, x), "Y": trial_metric(row, y),
               "Configuration": json.dumps(row["parameters"]), "Pareto frontier": row["id"] in frontier,
               "Selected": "Selected" if row["selected"] else "Evaluated"}
              for row in rows if trial_metric(row, x) is not None and trial_metric(row, y) is not None]
    if not points:
        st.info("The filtered trials contain no values for this pair.")
        return
    fig = px.scatter(points, x="X", y="Y", color="Pareto frontier" if frontier else "Selected",
                     symbol="Selected", hover_data=["Trial", "Configuration"], color_discrete_sequence=ui.COLORS)
    if x == "fpr":
        fig.add_vrect(x0=0, x1=.01, fillcolor="rgba(105,205,183,0.15)", line_width=0)
        st.caption("Shaded area shows the study’s 1% development FPR target.")
    fig.update_layout(xaxis_title=ui.LABEL[x], yaxis_title=ui.LABEL[y])
    ui.plot(fig, "validation-tradeoff")
    ui.download("Download trial tradeoff data", points, "trial-tradeoffs")


def training_gap(rows, parameters, ui):
    param = st.selectbox("Parameter for fold comparison", parameters)
    fig = go.Figure()
    for role, color in (("Train", ui.COLORS[1]), ("Validation", ui.COLORS[0])):
        entries = [(category(row["parameters"][param]), row.get(f"mean_{role.lower()}", {}).get("f1", {}), row["id"])
                   for row in rows if param in row["parameters"]]
        entries = [(x, metrics, key) for x, metrics, key in entries if metrics.get("mean") is not None]
        if entries:
            fig.add_scatter(x=[x for x, _, _ in entries], y=[row["mean"] for _, row, _ in entries], name=role,
                            mode="markers", customdata=[key for _, _, key in entries], marker={"color": color, "size": 9},
                            error_y={"type": "data", "array": [row.get("std") for _, row, _ in entries]},
                            hovertemplate="%{customdata}<br>Mean F1 %{y:.2%}<extra>%{fullData.name}</extra>")
    if not fig.data:
        st.info("Fold-level training F1 is unavailable for this strategy.")
        return
    fig.update_xaxes(title=param, type="category")
    fig.update_yaxes(title="Mean F1 across folds", range=[0, 1.03], tickformat=".0%")
    ui.plot(fig, "train-validation-gap")
    ui.table([{"Trial": row["id"],
               "Training mean": row["mean_train"]["f1"]["mean"], "Validation mean": row["mean_validation"]["f1"]["mean"],
               "Gap": row["mean_train"]["f1"]["mean"] - row["mean_validation"]["f1"]["mean"]}
              for row in rows if row.get("mean_train", {}).get("f1", {}).get("mean") is not None
              and row.get("mean_validation", {}).get("f1", {}).get("mean") is not None])


def history(rows, ui):
    best = float("-inf")
    values = []
    for row in sorted(rows, key=lambda item: item["order"]):
        score = trial_metric(row, "f1")
        if score is not None:
            best = max(score, best)
        values.append({"Trial": row["order"], "F1": score, "Best": best if math.isfinite(best) else None,
                       "ID": row["id"], "Status": row["status"]})
    frame = pd.DataFrame(values)
    fig = px.scatter(frame, x="Trial", y="F1", hover_data=["ID", "Status"], color_discrete_sequence=[ui.COLORS[0]])
    fig.add_scatter(x=frame["Trial"], y=frame["Best"], mode="lines", line_shape="hv", name="Best observed F1")
    fig.update_yaxes(title="Validation F1", tickformat=".0%", range=[0, 1.04])
    ui.plot(fig, "search-history")
    incumbent = values[0]["F1"] if values and values[0]["Trial"] == 1 else None
    comparison = f" · Best minus incumbent {best-incumbent:+.3f} F1" if incumbent is not None else ""
    st.caption(f"Observed trial time {sum(row.get('elapsed_seconds', 0) for row in rows):,.1f} seconds{comparison}. "
               "Trial order reflects execution order. Random sampling does not adapt to past scores.")


def parallel(rows, parameters, metrics, ui):
    color = st.selectbox("Color lines by", metrics, format_func=ui.LABEL.get)
    axes = st.multiselect("Hyperparameter axes", parameters, parameters[:min(4, len(parameters))])
    eligible = [row for row in rows if trial_metric(row, color) is not None]
    if not eligible or not axes:
        st.info("Select measured trials and at least one parameter.")
        return
    dimensions = []
    for key in axes:
        labels = [category(row["parameters"][key]) if key in row["parameters"] else "Not set" for row in eligible]
        domain = list(dict.fromkeys(labels))
        dimensions.append(dict(label=key, values=[domain.index(value) for value in labels],
                               tickvals=list(range(len(domain))), ticktext=domain))
    values = [trial_metric(row, color) for row in eligible]
    dimensions.append(dict(label=ui.LABEL[color], values=values))
    fig = go.Figure(go.Parcoords(dimensions=dimensions, line={"color": values, "colorscale": "Teal",
                                                              "showscale": True}, labelangle=-15))
    ui.plot(fig, "parallel-trials", height=430)
