"""Render full dataset lineage and actual learning measurements."""

import pandas as pd
import plotly.express as px
import streamlit as st

MODELS = {"logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
          "hist_gradient_boosting": "Histogram Gradient Boosting"}


def render(data, ui):
    if not data:
        st.info("Dataset expansion evidence is unavailable in this checkout.")
        return
    cic, fit, raw = data["cic"], data["cic_fit"], data["raw"]
    with st.container(border=True, key="expansion-summary"):
        st.subheader("Training Data")
        st.caption("Published measurements from the full labeled CIC archive and the expanded raw-capture study.")
        columns = st.columns(4)
        columns[0].metric("Original CIC rows", f"{cic['original_rows']:,}")
        columns[1].metric("Retained unique rows", f"{cic['retained']:,}")
        columns[2].metric("Rows per final CIC fit", f"{fit['training']:,}")
        columns[3].metric("Rows per raw flow model", f"{raw['training']['rows']:,}")
        st.caption(f"CIC final fits used {fit['training']/cic['original_rows']:.2%} of original archive rows "
                   f"and {fit['training']/cic['retained']:.2%} of the cleaned, unique corpus.")
    view = st.radio("Training data view", ["Learning curves", "Fit and split counts", "Files and exclusions",
                                          "Class and capture diversity"], horizontal=True)
    if view == "Learning curves":
        learning(data, ui)
    elif view == "Fit and split counts":
        fit_counts(data, ui)
    elif view == "Files and exclusions":
        show_files(data, ui)
    else:
        diversity(data, ui)
    ui.download("Download training provenance", {key: data[key] for key in ("cic", "cic_fit", "raw", "raw_sources", "integrity")},
                "training-data-provenance")


def learning(data, ui):
    axes = ("balanced_accuracy", "mcc", "f1", "accuracy", "precision", "recall", "fpr", "fnr",
            "training_seconds", "inference_seconds")
    metric = st.selectbox("Learning curve metric", axes, format_func=ui.LABEL.get)
    rows = [{"Flows fitted": row["training_rows"], "Model": MODELS[row["model"]], "Benign": row["benign"],
             "Malicious": row["malicious"], "Measure": row[metric] if metric.endswith("_seconds") else row["metrics"][metric],
             "CIC holdout rows": row["metrics"]["total"]} for row in data["learning"]]
    st.caption("Every point uses the same CIC holdout and its model's frozen validation threshold. "
               "Boosting was refitted at eight measured sizes. The other two classifiers have a measured full-size point.")
    draw = px.line(pd.DataFrame(rows).sort_values("Flows fitted"), x="Flows fitted", y="Measure", color="Model",
                   log_x=True, markers=True, hover_data=["Benign", "Malicious", "CIC holdout rows"],
                   color_discrete_sequence=ui.COLORS, labels={"Measure": ui.LABEL[metric]})
    if metric not in {"mcc", "training_seconds", "inference_seconds"}:
        draw.update_yaxes(range=[0, 1.03], tickformat=".0%")
    elif metric == "mcc":
        draw.update_yaxes(range=[-1.03, 1.03])
    ui.plot(draw, "measured-learning-sizes")
    ui.table(rows)
    ui.download("Download all learning measurements", data["learning"], "learning-curve-full")
    if study := data.get("adaptive_learning"):
        st.subheader("Size-specific threshold selection")
        st.caption(study["protocol"])
        records = [{"Flows fitted": point["training_rows"], "Threshold policy": label,
                    "Measure": point[metric] if metric.endswith("_seconds") else point[key][metric],
                    "Threshold": point[key]["threshold"]}
                   for point in study["points"] for key, label in
                   (("fixed", "Frozen threshold"), ("recalibrated", "Threshold selected at each size"))]
        chart = px.line(records, x="Flows fitted", y="Measure", color="Threshold policy", log_x=True,
                        markers=True, hover_data=["Threshold"], labels={"Measure": ui.LABEL[metric]},
                        color_discrete_sequence=ui.COLORS)
        ui.plot(chart, "threshold-recalibration-curve")
        ui.download("Download threshold recalibration measurements", study, "recalibration-learning")


def fit_counts(data, ui):
    pipeline = data["cic_fit"]
    history = data["fit_history"]
    raw = data["raw"]
    fits = [
        {"experiment": "Expanded CIC 80/20", "model": MODELS[name], "training": entry["training_rows"],
         "validation": pipeline["tuning"], "test": pipeline["test"], "basis": "120,000 of the fitting rows used in five held-day folds"}
        for name, entry in data["cic_models"].items()
    ]
    fits.extend({
        "experiment": "Expanded raw capture study", "model": MODELS[name], "training": raw["training"]["rows"],
        "validation": raw["training"]["rows"], "test": sum(item["matched"] for item in data["fresh_sources"]),
        "basis": "All curated rows in the final fit. Validation predictions are from separate capture-group folds."
    } for name in raw["models"])
    records = [*history, *fits]
    st.subheader("Rows passed to each final fit")
    ui.table(records)
    fig = px.bar(fits, y="model", x="training", color="experiment", orientation="h", barmode="group",
                 labels={"training": "Rows passed to fit", "model": "Classifier", "experiment": "Study"},
                 color_discrete_sequence=ui.COLORS)
    ui.plot(fig, "expanded-fit-counts")
    search = st.selectbox("Inspect fitting and validation counts by fold", list(data["cic_models"]),
                          format_func=MODELS.get)
    chosen = next(row for row in data["trials"] if row["model"] == search and row["selected"])
    ui.table([{key: value for key, value in row.items() if key != "metrics"} for row in chosen["folds"]])
    ui.download("Download fitting counts CSV", records, "training-fit-counts", csv=True)


def show_files(data, ui):
    cic = data["cic"]
    rows = [{"Dataset file": item["file"], "Original rows": item["quality"]["original_rows"],
             "Eligible rows": item["eligible"], "Unique rows kept": item["retained"],
             "Duplicate rows": item["duplicate"], "Conflicting labels on identical vectors": item["conflicting_labels"],
             "Empty labels": item["quality"].get("missing_labels", 0),
             "Unsupported protocol": item["quality"].get("unsupported_protocol", 0),
             "Invalid packet count": item["quality"].get("invalid_packet_count", 0)} for item in cic["files"]]
    st.subheader(cic["archive"])
    st.caption(f"{cic['archive_bytes']/1024**2:.1f} MiB compressed · {len(rows)} labeled CSV members")
    ui.table(rows)
    st.caption(f"{data['cic_fit']['excluded_diagnostic_near_rows']:,} additional rows shared rounded vectors "
               "with the reserved CIC diagnostic captures and were kept outside fitting and the 80/20 split.")
    st.subheader("Publisher raw captures")
    raw_sources = [{"Capture": item["capture"], "Split": item["split"], "Bytes processed": item["prefix_bytes"],
                    "Packets": item["packets"], "Extracted flows": item["extracted_flows"], "Matched labels": item["matched"],
                    "Complete capture": item["complete_file"]} for item in (*data["raw_sources"], *data["fresh_sources"])]
    ui.table(raw_sources)
    record = data["integrity"]
    st.warning(f"Quarantined Somfy 7-1. The analyzed prefix matched a development malware capture, and "
               f"{record['label_disagreements']:,} flow labels disagreed. The historical pooled evaluation is excluded here.")
    ui.download("Download CIC source inventory CSV", rows, "cic-source-inventory", csv=True)


def diversity(data, ui):
    raw, cic = data["raw"], data["cic"]
    selected = st.radio("Training corpus", ["Full cleaned CIC", "Expanded raw capture fits"], horizontal=True)
    raw_data = selected == "Expanded raw capture fits"
    corpus = raw["training"] if raw_data else cic
    class_data = corpus["classes" if raw_data else "target"]
    fig = px.bar(x=["Benign", "Malicious"], y=[class_data.get(key, 0) for key in ("0", "1")],
                 labels={"x": "Actual label", "y": "Flows"}, color_discrete_sequence=[ui.COLORS[0]])
    ui.plot(fig, "expanded-training-classes")
    with st.expander("Attack and protocol support", expanded=True):
        family = corpus["families" if raw_data else "labels"]
        distribution = [{"Label": name if name != "-" else "Unspecified attack family", "Flows": n} for name, n in family.items()]
        frame = pd.DataFrame(distribution).query("Label != 'BENIGN'").sort_values("Flows")
        if not frame.empty:
            ui.plot(px.bar(frame, x="Flows", y="Label", orientation="h"), "expanded-training-labels")
        if raw_data:
            entries = [{"Actual class": "Benign" if target == "0" else "Malicious", "Protocol": protocol, "Flows": rows}
                       for target, protocols in corpus["protocol"].items() for protocol, rows in protocols.items()]
        else:
            entries = [{"Protocol": {"6": "TCP", "17": "UDP"}.get(key, key), "Flows": rows} for key, rows in corpus["protocol"].items()]
        ui.table(entries)
    if raw_data:
        grouped = [{"Capture group": group["group"], "Benign": group["size"]-group["sum"], "Malicious": group["sum"]}
                   for group in corpus["groups"]]
    else:
        grouped = [{"Capture group": item["file"].split(".")[0], "Benign": item["retained_labels"].get("BENIGN", 0),
                    "Malicious": item["retained"]-item["retained_labels"].get("BENIGN", 0)} for item in cic["files"]]
    ui.plot(px.bar(pd.DataFrame(grouped), x="Capture group", y=["Benign", "Malicious"], barmode="group",
                   color_discrete_sequence=[ui.COLORS[2], ui.COLORS[3]],
                   labels={"value": "Retained flows", "variable": "Actual class"}), "expanded-capture-diversity")
