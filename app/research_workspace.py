"""Research navigation, isolated presentation panels, and evidence exports."""

from base64 import b64encode
import csv
from html import escape
import io
import json
from pathlib import Path

import streamlit as st
from streamlit.components.v1 import html as component_html

from app import research_evidence as evidence, research_panels as panels

SECTIONS = (
    "Research Overview", "Datasets and Preprocessing", "Experimental Methodology", "Models and Architecture",
    "Model Performance", "Hyperparameter Optimization", "Training Size and Learning Curves", "Ensemble Evolution",
    "Generalization and Independent Evaluation", "Attack and Protocol Performance", "Real PCAP Case Studies",
    "Efficiency and Runtime", "Tests and Verification", "Dataset Integrity", "Research Findings", "Limitations and Future Work",
)
VISUALS = {
    "Experimental Methodology": ("methodology",),
    "Models and Architecture": ("design", "models", "deployment"),
    "Real PCAP Case Studies": ("cases",),
    "Tests and Verification": ("tests",),
    "Dataset Integrity": ("integrity",),
    "Research Findings": ("findings",),
    "Limitations and Future Work": ("limits",),
}
OPTIONS = {
    "performance": ("Evaluation cohort", evidence.COHORTS),
    "confusion": ("Matrix cohort", evidence.COHORTS),
    "tuning": ("Parameter and model", {key:f"{label} / {axis}" for key,(label,_,axis) in panels.TUNING.items()}),
    "learning": ("Learning metric", {key:evidence.METRICS[key] for key in
                 ("balanced_accuracy","accuracy","precision","recall","f1","fpr","mcc","training_seconds")}),
    "attacks": ("Attack analysis", panels.ATTACKS),
    "cases": ("Capture replay", panels.CASES),
}


@st.cache_resource(show_spinner=False)
def cache(folder, model_root, revisions):
    return evidence.load(Path(folder), Path(model_root))


def load(folder, model_root):
    archived = folder.resolve().parents[1] / "models" / "release"
    files = [folder / f"{name}.json" for name in evidence.FILES] + [
        archived / "ensemble.json", archived / "ensemble-adaptive.json",
    ]
    revisions = tuple((path.name,path.stat().st_mtime_ns) for path in files if path.is_file())
    return cache(str(folder), str(model_root), revisions)


def controls(key):
    variant, normalized = None, False
    if key in OPTIONS:
        label, options = OPTIONS[key]
        choices = list(options)
        variant = st.selectbox(label, choices, index=choices.index(panels.VARIANT_DEFAULTS[key]),
                               format_func=options.__getitem__, key=f"exhibit_choice_{key}")
    if key == "confusion":
        normalized = st.checkbox("Normalize by actual class", key="normalize_presentation")
    return variant, normalized


def frame(svg, filename):
    # The SVG has only vector geometry and text. It can be rasterized locally without external assets.
    slug = json.dumps(filename)
    return f"""<!doctype html><html><head><meta charset="utf-8">
<style>
body {{ margin: 0; color:#b7c9de; font:15px Arial,sans-serif; }}
figure {{ margin:0 auto; width:min(100%, calc((100vh - 55px)*16/9)); }}
svg {{ display:block;width:100%;height:auto; }}
nav {{ display:flex;justify-content:center;gap:12px;padding:8px 0; }}
button {{ background:#172537;color:#f3f7ff;border:1px solid #57718d;border-radius:7px;padding:7px 14px;cursor:pointer; }}
</style></head><body>
<figure aria-label="Presentation panel" data-export-name="{escape(filename, quote=True)}">{svg}</figure>
<nav aria-label="Image downloads">
<button id="png" type="button" disabled>Download PNG</button>
<button id="svg" type="button">Download SVG</button>
<span role="status" id="export-status"></span>
</nav>
<script>
const filename = {slug};
const svg = document.getElementById("exhibit");
function svgBlob() {{
  return new Blob([new XMLSerializer().serializeToString(svg)], {{type:"image/svg+xml;charset=utf-8"}});
}}
function download(blob, extension) {{
  const href = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = href;
  link.download = filename + "." + extension;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}}
document.getElementById("svg").addEventListener("click", () => download(svgBlob(), "svg"));
async function preparePng() {{
  const url = URL.createObjectURL(svgBlob());
  const status = document.getElementById("export-status");
  const button = document.getElementById("png");
  try {{
    const image = new Image();
    image.src = url;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = 1920;
    canvas.height = 1080;
    canvas.getContext("2d").drawImage(image, 0, 0);
    const png = await new Promise(resolve => canvas.toBlob(resolve, "image/png"));
    if (!png) throw new Error("Rasterization failed");
    button.addEventListener("click", () => download(png, "png"));
    button.disabled = false;
  }} catch {{
    status.textContent = "PNG unavailable in this browser. Use the SVG export.";
  }} finally {{
    URL.revokeObjectURL(url);
  }}
}}
preparePng();
</script></body></html>"""


def rows_csv(rows):
    columns = list(dict.fromkeys(key for row in rows for key in row))
    target = io.StringIO()
    out = csv.DictWriter(target, fieldnames=columns)
    out.writeheader()
    for row in rows:
        out.writerow({key: json.dumps(value, ensure_ascii=False) if isinstance(value,(dict,list,tuple)) else value
                      for key,value in row.items()})
    return target.getvalue()


def display(data, key, *, theme="Dark", isolated=False, variant=None, normalized=False):
    try:
        shown = panels.exhibit(data, key, theme, variant=variant, normalized=normalized)
    except (KeyError, ValueError, OSError) as error:
        st.warning(f"This exhibit is unavailable in the current evidence bundle. {error}")
        return
    suffix = f"-{variant}" if variant else ""
    suffix += "-normalized" if normalized else ""
    filename = f"cs565-{key}{suffix}-{theme.lower()}"
    if isolated:
        content = frame(shown.svg, filename)
        if hasattr(st, "iframe"):
            st.iframe(content, height=679, alt="Presentation exhibit and image downloads")
        else:
            component_html(content, height=679, scrolling=False)
    else:
        encoded = b64encode(shown.svg.encode()).decode()
        st.html(f'<img alt="{escape(shown.title, quote=True)}" src="data:image/svg+xml;base64,{encoded}" '
                'style="display:block;width:100%;height:auto">')
    left,right=st.columns(2)
    payload={"schema":1,"panel":panels.PANELS[key],"variant":variant or panels.VARIANT_DEFAULTS.get(key),
             "sources":shown.sources,"metric_definitions":{"accuracy":"(TN + TP) / covered rows",
                "precision":"TP / predicted positive","recall":"TP / actual positive",
                "f1":"Harmonic mean of precision and recall","fpr":"FP / actual benign",
                "fnr":"FN / actual malicious","balanced_accuracy":"Mean of recall and specificity",
                "mcc":"Matthews correlation coefficient"},"rows":shown.rows}
    left.download_button("Download panel JSON",json.dumps(payload,ensure_ascii=False,indent=2),filename+".json",
                         "application/json",on_click="ignore",key=f"json_{key}")
    right.download_button("Download panel CSV",rows_csv(shown.rows),filename+".csv","text/csv",
                          on_click="ignore",key=f"csv_{key}")


def present(data):
    st.subheader("Presentation Mode")
    left,right=st.columns([3,1])
    key=left.selectbox("Presentation panel",list(panels.PANELS),format_func=panels.PANELS.__getitem__,
                       key="presentation_panel")
    theme=right.radio("Slide theme",("Light","Dark"),horizontal=True,key="presentation_theme")
    variant, normalized=controls(key)
    display(data,key,theme=theme,isolated=True,variant=variant,normalized=normalized)


def overview(data, folder):
    display(data,"overview")
    st.subheader("Research evidence index")
    index=data["RESEARCH_INDEX"]
    entries=index["experiments"]
    st.dataframe([{"Experiment":r["title"],"Dataset":r["dataset"],"Status":r["status"]} for r in entries],
                 hide_index=True,width="stretch")
    chosen=st.selectbox("Inspect source record",entries,format_func=lambda item:item["title"])
    st.markdown(f"**{chosen['status']}**")
    for key,label in (("objective","Objective"),("method","Method"),("models","Models"),
                      ("finding","Observed result"),("limitation","Limit")):
        st.markdown(f"**{label}**  \n{chosen[key]}")
    for name in chosen["artifacts"]:
        local=folder/name
        if local.is_file():
            st.download_button(f"Download {name}",local.read_bytes(),name,"application/json",
                               on_click="ignore",key=f"source_{name}")
    st.download_button("Download evidence index",json.dumps(index,indent=2),"CS565-research-index.json",
                       "application/json",on_click="ignore")


def show(data, view):
    available=VISUALS[view]
    key=(st.selectbox("Research exhibit",available,format_func=panels.PANELS.__getitem__)
         if len(available)>1 else available[0])
    variant, normalized=controls(key)
    display(data,key,variant=variant,normalized=normalized)
    if view == "Research Findings":
        findings(data)
    if view == "Models and Architecture":
        with st.expander("Training provenance and exact artifact identities"):
            inventory=data["ADAPTIVE_ENSEMBLE"]["inventory"]
            st.dataframe([{"Model":item["model"],"Generation":item["generation"],"Fitted rows":item["training_rows"],
                           "Feature schema":item["feature_schema"],"Role":item["role"],"SHA-256":digest}
                          for digest,item in inventory.items()],hide_index=True,width="stretch")
    if view == "Tests and Verification":
        verification=data.files.get("RESEARCH_VERIFICATION", {})
        if verification.get("automated_test_categories"):
            with st.expander("Automated test coverage"):
                st.dataframe([{"Test module":label,"Passing cases":n}
                              for label,n in verification["automated_test_categories"].items()],
                             hide_index=True,width="stretch")
    if view == "Limitations and Future Work":
        reference=Path(__file__).resolve().parents[1] / "docs" / "APPROVED_GOALS_REFERENCE.md"
        if reference.is_file():
            with st.expander("Approved goals reference"):
                st.markdown(reference.read_text())
    if view == "Dataset Integrity":
        st.caption("The invalidated Somfy 7-1 cohort is excluded from selectable performance comparisons.")


def findings(data):
    from app.research_panels import RELEASE, ADAPTIVE, HGB
    adaptive=data["ADAPTIVE_ENSEMBLE"]
    prior=adaptive["historical"]["results"]
    stage=data["DATASET_EXPANSION"]
    r=data.cohort("diagnostic").models[RELEASE]
    final=adaptive["independent"]["results"]
    point=data["ADAPTIVE_LEARNING"]["points"][-1]
    listed=[
        ("Does more training data improve every fit?", "Expanded CIC cutoff study",
         f"Full-size balanced accuracy changed from {evidence.rate(point['fixed']['balanced_accuracy'])} to {evidence.rate(point['recalibrated']['balanced_accuracy'])}.",
         "Cutoff selection affects the measured size curve. Compare fit sizes on the same holdout."),
        ("Can an aggregate metric hide badly distributed errors?", "Kenjiro and Somfy diagnostic",
         f"Release F1 was {evidence.rate(r['f1'])} while FPR was {evidence.rate(r['fpr'])}.",
         "Review errors by class and estimate investigation workload before deploying."),
        ("Can the vote suppress individual detections?", "set6 diagnostic",
         f"The largest observed release vote was {adaptive['diagnostics']['set6.pcap']['results'][RELEASE]['score_max']:.6f}, below the deployment cutoff.",
         "Investigate disagreement as a lead. Set6 has no adjudicated flow-level labels."),
        ("Do published policies transfer equally well?", "Reserved capture comparison",
         f"Release FP/FN were {final[RELEASE]['profiles']['Balanced']['fp']}/{final[RELEASE]['profiles']['Balanced']['fn']}. "
         f"Adaptive FP/FN were {final[ADAPTIVE]['profiles']['Balanced']['fp']}/{final[ADAPTIVE]['profiles']['Balanced']['fn']}.",
         "A reduction in false alerts can cost recall. The release stayed in production."),
        ("What does pooled recall miss?", "Historical Gafgyt behavior",
         f"Release caught {prior[RELEASE]['by_attack']['C&C-HeartBeat']['tp']} heartbeat flows. Adaptive caught "
         f"{prior[ADAPTIVE]['by_attack']['C&C-HeartBeat']['tp']} and capture-balanced HGB caught {prior[HGB]['by_attack']['C&C-HeartBeat']['tp']}.",
         "Inspect rare groups separately. Their limited support restricts broader claims."),
        ("How much evidence supports malicious UDP?", "Raw development audit",
         f"The raw fit included {stage['raw']['training']['protocol']['1']['UDP']} malicious UDP flows. "
         f"The reserved UDP subset had {final[RELEASE]['by_protocol']['UDP']['tp']+final[RELEASE]['by_protocol']['UDP']['fn']} positives.",
         "Collect independent malicious UDP before claiming detection recall."),
        ("Can file identity invalidate a test?", "Somfy alias investigation",
         f"An identical prefix corresponded to {stage['integrity']['label_disagreements']:,} conflicting flow labels.",
         "Quarantine the recording and validate dataset identity before comparing detection."),
    ]
    for question,experiment,observed,implication in listed:
        with st.expander(question):
            st.caption(experiment)
            st.write(observed)
            st.write(implication)
