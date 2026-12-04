"""Plotly charts with a consistent dark palette and bounded input cardinality."""

import numpy as np
import pandas as pd
import plotly.graph_objects as go

COLORS = ["#6CDEC8", "#F8BA76", "#9AAEFF"]
GRID = "#26354A"


def layout(figure, *, height=268, legend=False, left=36):
    figure.update_layout(
        height=height, margin=dict(l=left, r=16, t=22, b=38),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#B8C8DC", family="system-ui, sans-serif", size=12),
        hoverlabel=dict(bgcolor="#19283b", bordercolor=GRID, font_color="#EEF6FF"),
        legend=dict(orientation="h", y=1, yanchor="bottom", x=0),
        showlegend=legend,
    )
    figure.update_xaxes(gridcolor=GRID, zerolinecolor=GRID, automargin=True)
    figure.update_yaxes(gridcolor=GRID, zerolinecolor=GRID, automargin=True)
    return figure


def donut(labels, counts, colors=COLORS):
    figure = go.Figure(go.Pie(
        labels=labels, values=counts, hole=0.68, sort=False, marker={"colors": colors},
        textinfo="none", hovertemplate="%{label}<br>%{value:,} · %{percent}<extra></extra>",
    ))
    figure.add_annotation(text=f"<b>{sum(counts):,}</b><br>flows", showarrow=False, font_size=15)
    return layout(figure, legend=True)


def activity(flows):
    times = pd.to_datetime(flows["start_time"], format="ISO8601", utc=True, errors="coerce")
    valid = flows.loc[times.notna(), ["prediction"]].copy()
    if valid.empty:
        return None
    valid["at"] = times.loc[valid.index]
    span = (valid["at"].max() - valid["at"].min()).total_seconds()
    step_seconds = max(1, int(np.ceil(span / 48)))
    valid["at"] = valid["at"].dt.floor(f"{step_seconds}s")
    grouped = valid.groupby("at")["prediction"].agg(["size", "sum"])
    # Fill true zero periods between observed flow starts.
    grouped = grouped.reindex(pd.date_range(grouped.index.min(), grouped.index.max(), freq=f"{step_seconds}s"), fill_value=0)
    figure = go.Figure()
    figure.add_trace(go.Scatter(
        x=grouped.index, y=grouped["size"], name="All flow starts",
        fill="tozeroy", fillcolor="rgba(108,222,200,0.11)", line=dict(color=COLORS[0], width=2),
    ))
    figure.add_trace(go.Scatter(
        x=grouped.index, y=grouped["sum"], name="Flagged flow starts", mode="lines+markers", yaxis="y2",
        line=dict(color=COLORS[1], width=2), marker=dict(size=4),
    ))
    figure.update_layout(hovermode="x unified", xaxis_title="Flow start (UTC)", yaxis_title=f"Flows / {step_seconds} s")
    layout(figure, height=285, legend=True)
    figure.update_layout(
        margin_r=55, margin_t=40,
        yaxis2=dict(title=dict(text=f"Flagged / {step_seconds} s", font=dict(color=COLORS[1])),
                    overlaying="y", side="right", showgrid=False, rangemode="tozero"),
    )
    return figure


def scores(flows, threshold):
    observations, bounds = np.histogram(flows["model_score"], bins=24, range=(0, 1))
    middle = (bounds[:-1] + bounds[1:]) / 2
    figure = go.Figure(go.Bar(
        x=middle, y=observations, width=0.038, marker_color=COLORS[2],
        customdata=np.column_stack((bounds[:-1], bounds[1:])),
        hovertemplate="%{customdata[0]:.2f}–%{customdata[1]:.2f}<br>%{y:,} flows<extra></extra>",
    ))
    figure.add_vline(x=threshold, line_color=COLORS[1], line_dash="dash")
    figure.update_layout(xaxis_title="Model score", yaxis_title="Flows", xaxis_range=[0, 1])
    return layout(figure)


def ranks(flagged, column):
    counts = flagged[column].astype(str).value_counts().head(7).sort_values()
    figure = go.Figure(go.Bar(
        x=counts.tolist(), y=counts.index.tolist(), orientation="h", marker_color=COLORS[1],
        hovertemplate="%{y}<br>%{x:,} flagged flows<extra></extra>",
    ))
    figure.update_layout(xaxis_title="Flagged flows", yaxis=dict(type="category", showgrid=False))
    return layout(figure, height=237, left=40)


def benchmark_curves(models, labels, curve_type):
    figure = go.Figure()
    for index, (name, model) in enumerate(models.items()):
        x, y = zip(*model[curve_type], strict=True)
        metric = "average_precision" if curve_type == "pr_curve" else "roc_auc"
        value = model["profiles"]["Validated default"]["heldout"][metric]
        figure.add_scatter(
            x=x, y=y, mode="lines", name=f"{labels[name]} · {value:.3f}",
            line=dict(color=COLORS[index], width=2),
        )
    x_label, y_label = ("Recall", "Precision") if curve_type == "pr_curve" else ("False-positive rate", "True-positive rate")
    figure.update_xaxes(title=x_label, range=[0, 1.01], tickformat=".0%")
    figure.update_yaxes(title=y_label, range=[0, 1.01], tickformat=".0%")
    layout(figure, height=310, legend=True)
    figure.update_layout(margin_t=76)
    return figure


def confusion(data):
    matrix = [[data["tn"], data["fp"]], [data["fn"], data["tp"]]]
    figure = go.Figure(go.Heatmap(
        z=matrix, x=["Benign", "Suspicious"], y=["Benign", "Malicious"],
        text=[[f"{count:,}" for count in row] for row in matrix], texttemplate="%{text}",
        colorscale=[[0, "#19253a"], [1, "#287e72"]], showscale=False,
        hovertemplate="Actual %{y}<br>Predicted %{x}<br>%{z:,} flows<extra></extra>",
    ))
    figure.update_xaxes(title="Prediction", side="bottom")
    figure.update_yaxes(title="Reference label", autorange="reversed")
    return layout(figure, left=66)


def reliability(model):
    points = model["validation_calibration"]["bins"]
    figure = go.Figure(go.Scatter(
        x=[p["score"] for p in points], y=[p["observed"] for p in points],
        customdata=[p["n"] for p in points], mode="lines+markers",
        line=dict(color=COLORS[2], width=2),
        hovertemplate="Mean score %{x:.2f}<br>Attack fraction %{y:.1%}<br>%{customdata:,} flows<extra></extra>",
    ))
    figure.add_shape(type="line", x0=0, y0=0, x1=1, y1=1, line=dict(color="#8392ad", dash="dot"))
    figure.update_xaxes(title="Mean validation score", range=[0, 1.01])
    figure.update_yaxes(title="Observed attack fraction", range=[0, 1.01], tickformat=".0%")
    return layout(figure)
