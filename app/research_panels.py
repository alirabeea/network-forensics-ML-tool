"""Produce presentation exhibits from auditable evidence and research context."""

from dataclasses import dataclass
import math

from app.presentation_canvas import Canvas
from app.research_evidence import ADAPTIVE, ALGORITHMS, CORE, HGB, METRICS, RELEASE, counts, rate

PANELS = {
    "title": "Project Title",
    "overview": "Research Overview",
    "design": "Design Description",
    "methodology": "Experimental Methodology",
    "data": "Dataset Preparation",
    "data-mix": "Dataset and Protocol Coverage",
    "models": "Models and Architecture",
    "deployment": "Deployed Ensemble",
    "performance": "Core Model Performance",
    "confusion": "Confusion Matrices",
    "tuning": "Hyperparameter Optimization",
    "learning": "Training Size and Learning Curves",
    "evolution": "Ensemble Evolution",
    "false-positives": "False Positive Analysis",
    "generalization": "Generalization",
    "attacks": "Attack and Protocol Performance",
    "cases": "Real PCAP Case Studies",
    "integrity": "Dataset Integrity",
    "efficiency": "Efficiency and Runtime",
    "tests": "Tests",
    "findings": "Key Research Findings",
    "limits": "Incomplete Goals and Possible Improvements",
}

SHORT = {RELEASE: "Production release", ADAPTIVE: "Adaptive candidate", HGB: "Capture-balanced HGB",
         "Capture-balanced research ensemble": "Capture-balanced vote", "Grouped generalization candidate": "Grouped candidate",
         "Expanded CIC Histogram Gradient Boosting": "Expanded CIC HGB",
         "Expanded CIC Logistic Regression": "Expanded CIC LR", "Expanded CIC Random Forest": "Expanded CIC RF",
         "Histogram Gradient Boosting": "Histogram boosting"}

TUNING = {
    "lr": ("Logistic Regression", "C", "Regularization C"),
    "forest": ("Random Forest", "n_estimators", "Number of trees"),
    "depth": ("Random Forest", "max_depth", "Maximum depth"),
    "boost": ("Histogram Gradient Boosting", "learning_rate", "Learning rate"),
    "leaves": ("Histogram Gradient Boosting", "max_leaf_nodes", "Maximum leaves"),
    "adaptive": ("Adaptive Ensemble", "threshold", "Decision cutoff"),
}
CASES = {
    "set6": "set6",
    "slammer": "Slammer",
    "cic": "CIC Monday and Tuesday",
    "controls": "HTTP and DNS controls",
    "iot": "Independent IoT captures",
}
ATTACKS = {"behaviors": "Malicious behaviors", "lengths": "Flow lengths", "protocols": "Protocols and FTP-Patator"}
VARIANT_DEFAULTS = {"performance": "cic-grouped", "confusion": "adaptive-reserved", "tuning": "forest",
                    "learning": "balanced_accuracy", "cases": "set6", "attacks": "behaviors"}


@dataclass
class Exhibit:
    title: str
    svg: str
    rows: list
    sources: tuple


def exhibit(evidence, key, theme="Light", *, variant=None, normalized=False):
    builders = {
        "title": title, "overview": overview, "design": design, "methodology": methodology, "data": data,
        "data-mix": data_mix, "models": models, "deployment": deployment, "performance": performance,
        "confusion": confusion, "tuning": tuning, "learning": learning, "evolution": evolution,
        "false-positives": false_positives, "generalization": generalization, "attacks": attacks,
        "cases": cases, "integrity": integrity, "efficiency": efficiency, "tests": tests, "findings": findings,
        "limits": limits,
    }
    canvas, rows, sources = builders[key](evidence, theme, variant or VARIANT_DEFAULTS.get(key), normalized)
    return Exhibit(canvas.title, canvas.svg(), rows, sources)


def scene(theme, title, kicker, subtitle, *sources):
    labels = "  /  ".join(sources)
    return Canvas(title, theme, kicker, subtitle, labels), sources


def title(e, theme, variant, norm):
    c, sources = scene(theme, "Network Forensics with Machine Learning", "Project title",
                       "Ali Rabeea and Mitchell Calapai  /  UMass Amherst  /  Fall 2026", "CS 565 research project")
    cards = [("Research question", "How well can machine learning prioritize flows in previously collected network traffic?"),
             ("Design", "A Python application reconstructs network flows, classifies traffic and exports evidence for forensic review.")]
    c.cards(cards, y=370, height=334)
    c.footer("CIC-IDS2017 and IoT-23v2 experiments with offline packet-capture evaluation.")
    return c, [{"topic": name, "description": detail} for name, detail in cards], sources


def overview(e, theme, variant, norm):
    x = e["DATASET_EXPANSION"]
    a = e["ADAPTIVE_ENSEMBLE"]
    verified = e.files.get("RESEARCH_VERIFICATION", {}).get("pytest", {})
    recorded_count = len(e["FINAL_TRIALS"]["trials"]) + len(e["ADAPTIVE_TRIALS"]["trials"])
    c, sources = scene(theme, "Research overview", "CS 565 network forensics",
                       "Machine learning scores stored packet captures to help investigators prioritize flows.",
                       "EXPERIMENT_EVIDENCE", "DATASET_EXPANSION", "ADAPTIVE_ENSEMBLE", "RESEARCH_VERIFICATION")
    inventory = len(a["inventory"])
    anomaly = sum(item["score_kind"] == "anomaly" for item in a["inventory"].values())
    stats = [
        ("Archived CIC rows", f"{x['cic']['original_rows']:,}", "CIC-IDS2017 source"),
        ("Unique model artifacts", f"{inventory:,}", f"{inventory-anomaly} classifiers · {anomaly} rankers"),
        ("Search configurations", f"{recorded_count:,}", "Final and adaptive trial logs"),
        ("Automated tests passed", f"{verified['passed']:,}" if verified else "Unavailable", "Recorded Pytest run"),
    ]
    c.stats(stats)
    timeline = [("Original CIC models", "Comparison of standard and grouped evaluation."),
                ("Raw PCAP and richer features", "IoT-23 flow inference, packet specialists and anomaly ranks."),
                ("Dataset expansion", "Full CIC archive and capture-balanced raw fitting."),
                ("Adaptive evaluation", "New capture tests and threshold recalibration. Release vote retained.")]
    c.cards(timeline, y=505, height=187)
    return c, [{"label": name, "value": value, "description": detail} for name, value, detail in stats+[
        (name, index+1, detail) for index,(name,detail) in enumerate(timeline)]], sources


def design(e, theme, variant, norm):
    c, sources = scene(theme, "Design Description", "Application data flow",
                       "Investigators upload a stored capture and review the observed flows and model evidence.",
                       "docs/ARCHITECTURE.md", "models/release/ensemble.json")
    nodes = [
        ("1. Upload capture", "Accept PCAP and PCAPNG."),
        ("2. Parse packets", "Read headers, timestamps and protocol fields."),
        ("3. Reconstruct flows", "Group related packets in both directions."),
        ("4. Extract features", "Calculate lengths, timing and activity."),
        ("5. Prepare inputs", "Apply the compatible schema and fitted preprocessing."),
        ("6. Classify flows", "Run ML models and the deployed vote."),
        ("7. Inspect evidence", "Review flags, disagreement and packet context."),
        ("8. Export reports", "Download flow data and evidence."),
    ]
    c.flow(nodes, supplements=[("Optional Suricata branch", "With explicit opt-in, Suricata reads the capture independently and adds its own evidence to the report.")])
    c.footer("Default mode runs the ML branch. Unflagged flows can still warrant manual review.")
    return c, [{"stage":i+1,"name":name,"description":detail} for i,(name,detail) in enumerate(nodes)]+[
        {"stage":"optional","name":"Suricata","description":"Independent signature branch feeds investigation and reports."}], sources


def methodology(e, theme, variant, norm):
    s = e["EXPERIMENT_EVIDENCE"]["study"]
    standard, grouped = (s["protocols"][key] for key in ("standard", "grouped"))
    c, sources = scene(theme, "Experimental methodology", "Design Description - Part 2",
                       "The original CIC experiment separates final test rows from training and validation.",
                       "EXPERIMENT_EVIDENCE", "DATASET_EXPANSION", "ADAPTIVE_TRIALS")
    diagram = [("1. Labeled data", "CIC-IDS2017 flow table."),
               ("2. Cleaning", "Exclude malformed or contradictory rows."),
               ("3. Feature selection", "Retain 21 verified packet and flow features."),
               ("4. Partition", f"Standard fit {standard['train']:,}. Test {standard['test']:,}."),
               ("5. Fit in folds", f"Train and validate in {s['folds']} development folds."),
               ("6. Select settings", "Choose hyperparameters and cutoff on validation."),
               ("7. Score holdout", "Report accuracy, precision, recall and F1."),
               ("8. Test transfer", "Score separately labeled capture environments.")]
    c.flow(diagram, supplements=[("Grouped CIC check", f"Fit {grouped['train']:,}. Test {grouped['test']:,}. Related feature vectors stay in one partition.")])
    c.footer("Later calibration used nested capture-group folds. Reused diagnostic rows remain labeled as development evidence.")
    return c, [{"protocol": key, "train": p["train"], "test": p["test"], "folds": s["folds"],
                "test_fraction": p["test_fraction"]} for key,p in s["protocols"].items()], sources


def data(e, theme, variant, norm):
    x=e["DATASET_EXPANSION"]
    cic, fit, raw=x["cic"],x["cic_fit"],x["raw"]["training"]
    c, sources = scene(theme, "Dataset preparation", "CIC-IDS2017 expansion",
                       "The archive, cleaned corpus, diagnostic reservation and fitted partitions have different denominators.",
                       "DATASET_EXPANSION")
    rows = [("Original archive",cic["original_rows"],"Published input rows"),
            ("Eligible",cic["eligible"],"After validity, label and protocol checks"),
            ("Retained unique",cic["retained"],"After exact duplicates and conflicting labels"),
            ("Reserved diagnostic vectors",fit["excluded_diagnostic_near_rows"],"Outside expanded fit and test"),
            ("Expanded CIC fit",fit["training"],"Per Logistic Regression, RF and HGB"),
            ("Expanded CIC held out",fit["test"],"Rounded-feature partitions")]
    c.table(("Stage","Rows"),[(a,f"{b:,}") for a,b,_ in rows],w=790,widths=(.69,.31),row_height=76)
    c.rect(888, 320, 956, 513)
    c.text(922, 371, "Archive to fitted partition", 33, weight=700)
    for i,(label,value) in enumerate((("Published",cic["original_rows"]),("Eligible",cic["eligible"]),
                                      ("Unique",cic["retained"]),
                                      ("Fit and holdout",fit["training"] + fit["test"]))):
        y=426+i*98
        c.text(922,y,label,25,color="muted")
        c.rect(922,y+15,782*value/cic["original_rows"],32,c.p["accent"],6)
    c.footer(f"Removed {cic['duplicates']:,} duplicate rows and {cic['conflicting_label_rows']:,} conflicting-label rows. Separately, each capture-balanced raw model used {raw['rows']:,} rows.")
    return c,[{"stage":a,"rows":b,"meaning":d} for a,b,d in rows]+[
        {"stage":"Exact duplicates","rows":cic["duplicates"]},{"stage":"Conflicting-label rows","rows":cic["conflicting_label_rows"]},
        {"stage":"Expanded raw fit per model","rows":raw["rows"]}],sources


def data_mix(e, theme, variant, norm):
    x=e["DATASET_EXPANSION"]
    cic, raw=x["cic"],x["raw"]["training"]
    c, sources=scene(theme,"Dataset and protocol coverage","Training data",
                     "CIC archive counts describe cleaned rows. IoT counts describe the capture-balanced raw development fit.",
                     "DATASET_EXPANSION")
    rows=[
        ("CIC class mix", f"{cic['target']['0']:,} benign and {cic['target']['1']:,} malicious rows."),
        ("CIC protocols", f"{cic['protocol']['6']:,} TCP and {cic['protocol']['17']:,} UDP. Five days contribute to the cleaned archive."),
        ("Raw class mix", f"{raw['classes']['0']:,} benign and {raw['classes']['1']:,} malicious flows. Port scans contribute {raw['families']['PartOfAHorizontalPortScan']:,} positives."),
        ("Malicious UDP coverage", f"{raw['protocol']['1']['UDP']:,} raw development positives. The new reserved cohort contains benign UDP only."),
    ]
    c.cards(rows,height=242)
    c.footer("Training Data contains all recorded families, capture groups, protocols and fit counts.")
    return c,[{"dataset":"Clean CIC","labels":cic["labels"],"classes":cic["target"],"protocol":cic["protocol"],"days":cic["day"]},
              {"dataset":"Capture-balanced raw","classes":raw["classes"],"protocol":raw["protocol"],
               "families":raw["families"],"groups":raw["groups"],"packet_sizes":raw["packet_sizes"]}],sources


def models(e, theme, variant, norm):
    c, sources=scene(theme,"Models and architecture","Classifiers and forensic evidence",
                     "Production uses three supervised components. Specialist and research models remain available for analysis.",
                     "ADAPTIVE_ENSEMBLE inventory", "models/release/ensemble.json")
    rows=[
        ("Logistic Regression","Linear baseline and release voter","21-feature CIC and raw PCAP"),
        ("Random Forest","Nonlinear classifier and mixed-data voter","21-feature CIC and raw PCAP"),
        ("Histogram Gradient Boosting","Boosted classifier and release voter","21-feature CIC and raw PCAP"),
        ("Singleton classifier","Supporting evidence for one-packet flows","Packet-specialist feature schema"),
        ("Isolation Forest","Supporting anomaly rank","Raw PCAP research schema"),
        ("Weighted and adaptive ensembles","Release policy and research candidates","Compatible component scores"),
    ]
    c.table(("Family","Role","Inputs"),rows,widths=(.35,.35,.30),font=25,row_height=74)
    c.footer("Training cohorts and artifact identities are available in the model inventory.")
    return c,[{"model":a,"role":b,"input":d} for a,b,d in rows],sources


def deployment(e, theme, variant, norm):
    p=e.policy
    names = {"lr":"Raw Logistic Regression","forest":"Mixed Random Forest","boost":"Raw Histogram Gradient Boosting"}
    branch=p["branches"][0]
    rows=[{"id":key,"model":names[key],"weight":weight,"vote_cutoff":cut[0],"artifact":p["artifacts"][key],
           "route":branch["scope"],"ensemble_cutoff":p["threshold"],"policy_sha256":e.policy_sha256}
          for key,weight,cut in zip(branch["inputs"],branch["weights"],branch["parameters"],strict=True)]
    c,sources=scene(theme,"Deployed ensemble","Design Description",
                    "The release sends each compatible flow to the same three models and adds weights for positive votes.",
                    "models/release/ensemble.json")
    c.stats([("Final cutoff",f"{p['threshold']:.6f}","Weighted binary-vote score"),
             ("Largest two votes",f"{sum(sorted(branch['weights'])[-2:]):.6f}","Below the final cutoff"),
             ("Routes","1","All compatible flows")])
    c.table(("Production component","Model cutoff","Vote weight"),
            [(row["model"],f"{row['vote_cutoff']:.6f}",f"{row['weight']:.6f}") for row in rows],
            y=525,widths=(.52,.24,.24),row_height=79)
    c.footer("All three votes must agree. The displayed cutoff measures weighted votes.")
    return c,rows,sources


def performance(e,theme,variant,norm):
    cohort=e.cohort(variant)
    c,sources=scene(theme,"Core model performance","Experimental Results",cohort.description, cohort.source)
    c.bars(cohort.models,CORE,METRICS)
    c.table(("Model", "Accuracy","Precision","Recall","F1"),
            [(f"{i+1}",*[rate(v[k]) for k in CORE]) for i,v in enumerate(cohort.models.values())],
            x=1154,y=319,w=690,widths=(.13,.23,.22,.21,.21),font=21,row_height=66)
    for index,name in enumerate(cohort.models):
        c.dot(1180,640+48*index,c.p["series"][index])
        c.text(1210,649+48*index,f"{index+1}  {SHORT.get(name,name)}",25)
    c.footer("Labeled rows and cutoffs come from the selected protocol. Artifact identities accompany the export.")
    return c,cohort.rows(),sources


def confusion(e,theme,variant,norm):
    cohort=e.cohort(variant)
    c,sources=scene(theme,"Confusion matrices","Experimental Results",cohort.description,cohort.source)
    items=list(cohort.models.items())
    if norm:
        def cell(a,b):
            return rate(a/b,4) if b else "Unavailable"
    else:
        def cell(a,b):
            return f"{a:,}"
    for i,(name,r) in enumerate(items):
        left=76+i*596
        c.rect(left,322,574,548)
        c.text(left+22,368,SHORT.get(name,name),29,weight=700)
        c.text(left+168,425,"Predicted benign",21,color="muted")
        c.text(left+374,425,"Predicted malicious",21,color="muted")
        for row,(a,b) in enumerate(((r["tn"],r["fp"]),(r["fn"],r["tp"]))):
            y=449+row*106
            c.text(left+22,y+56,"Actual benign" if row==0 else "Actual malicious",19,color="muted")
            for col,(value, tag) in enumerate(zip((a,b),("TN","FP") if row==0 else ("FN","TP"),strict=True)):
                x=left+190+col*180
                color="accent" if row==col else "warm"
                c.rect(x,y,158,90,c.p["bg"],12,stroke=c.p[color])
                c.text(x+12,y+24,tag,19,color=color,weight=700)
                c.text(x+12,y+66,cell(value,a+b),26,weight=700)
        c.text(left+20,699,f"Recall {rate(r['recall'])}   ·   Specificity {rate(r['specificity'])}",23)
        c.text(left+20,745,f"FPR {rate(r['fpr'])}   ·   FNR {rate(r['fnr'])}",23)
        mcc="Unavailable" if r["mcc"] is None else f"{r['mcc']:.4f}"
        c.text(left+20,790,f"Balanced accuracy {rate(r['balanced_accuracy'])}   ·   MCC {mcc}",21)
        c.text(left+20,829,f"Abstentions {r.get('abstained',0):,}",20,color="muted")
    c.footer("Rows are actual labels. Columns are model predictions. "+(
        "Percentages use the actual class as denominator." if norm else "Every cell reports its exact observed count."))
    return c,cohort.rows(),sources


def tuning(e,theme,variant,norm):
    label,param,axis=TUNING[variant]
    adaptive=variant=="adaptive"
    source="ADAPTIVE_TRIALS" if adaptive else "FINAL_TRIALS"
    raw=e[source]["trials"]
    model={"depth":"forest","leaves":"boost"}.get(variant,variant)
    search=raw if adaptive else [v for v in raw if v["protocol"]=="grouped" and v["model"]==model]
    chosen=next(v for v in search if v["selected"])
    usable=[v for v in search if type(v["parameters"].get(param)) in (int,float) and v["validation"].get("f1") is not None]
    vals=sorted({v["parameters"][param] for v in usable})
    ticks=list(enumerate(vals))
    points=[(vals.index(v["parameters"][param]),v["validation"]["f1"]) for v in usable]
    selected=[(vals.index(chosen["parameters"][param]),chosen["validation"]["f1"])] if chosen in usable else []
    c,sources=scene(theme,"Hyperparameter optimization","Experimental Results",
                    f"{label}  /  Capture-group development validation  /  {len(search)} recorded configurations",source)
    low=max(0,math.floor(min(b for _,b in points)*10)/10)
    if low==1:
        low=.9
    c.chart([("Measured trials",points),("Selected configuration",selected)],title="Validation F1 across measured trials",
            x_label=axis,y_label="Malicious-class F1",x_range=(-.45,len(vals)-.55),y_range=(low,1),
            x_ticks=[(x,f"{v:g}") for x,v in ticks],
            y_ticks=[(v,f"{v:.0%}") for v in (low,(low+1)/2,1)],
            mode="scatter",w=1090)
    c.rect(1190,320,654,560)
    c.text(1220,372,"Selected configuration",33,weight=700)
    shown=[(axis,chosen["parameters"].get(param)),
           ("Validation F1",rate(chosen["validation"]["f1"])),
           ("Validation recall",rate(chosen["validation"]["recall"])),
           ("Validation FPR",rate(chosen["validation"]["fpr"])),
           ("ID",chosen["id"])]
    if adaptive:
        shown[-1]=("Fusion","Equal LR and RF hard votes")
    for i,(k,v) in enumerate(shown):
        y=423+i*86
        c.text(1220,y,k,21,color="muted")
        c.text(1220,y+34,str(v),30,weight=700)
    c.footer("Each point is a trial with its other settings. Some points overlap. Selection used validation results.")
    return c,[{"id":v["id"], "dataset":v.get("dataset_id","Expanded raw capture development"),
               "partition":"Grouped development", "parameters":v["parameters"], "selected":v["selected"],
               "model_version":v.get("model_version","Adaptive research"), "validation":v["validation"],
               "folds":v.get("folds",[])} for v in search], sources


def learning(e,theme,variant,norm):
    data=e["DATASET_EXPANSION"]
    adaptive=e["ADAPTIVE_LEARNING"]
    name=METRICS[variant]
    fixed=[row for row in data["learning"] if row["model"]=="hist_gradient_boosting"]
    changed=adaptive["points"]
    def point(row, key):
        return row[variant] if variant=="training_seconds" else row[key][variant]
    series=[("Frozen cutoff",[(math.log10(r["training_rows"]),point(r,"metrics")) for r in fixed]),
            ("Size-specific cutoff",[(math.log10(r["training_rows"]),point(r,"recalibrated")) for r in changed])]
    c,sources=scene(theme,"Training size and learning curves","Experimental Results",
                    f"Histogram Gradient Boosting  /  Fixed {data['cic_fit']['test']:,}-row CIC holdout  /  {name}",
                    "DATASET_EXPANSION","ADAPTIVE_LEARNING")
    latest=changed[-1]
    values=[b for _, points in series for _,b in points if b is not None]
    label=lambda v:f"{v:.0%}"
    if variant=="training_seconds":
        top=max(1,math.ceil(max(values)))
        low=0
        label=lambda v:f"{v:g}"
    elif variant=="mcc":
        low,top=0,1
        label=lambda v:f"{v:.2f}"
    else:
        low,top=0,1
    c.chart(series,title="Measured fits at increasing data sizes",x_label="Training rows (log scale)",y_label=name,
            x_range=(3.86,6.36),y_range=(low,top),
            x_ticks=[(math.log10(v),t) for v,t in [(10_000,"10k"),(25_000,"25k"),(50_000,"50k"),(100_000,"100k"),
                     (250_000,"250k"),(500_000,"500k"),(1_000_000,"1M"),(1_581_489,"1.58M")]],
            y_ticks=[(low+(top-low)*i/4,label(low+(top-low)*i/4)) for i in range(5)])
    c.footer(f"Full-size balanced accuracy moved from {rate(latest['fixed']['balanced_accuracy'])} to "
             f"{rate(latest['recalibrated']['balanced_accuracy'])} after cutoff selection in held-day folds.")
    return c,[{"threshold_policy":"Frozen",**v} for v in fixed]+[
        {"threshold_policy":"Size-specific",**v} for v in changed],sources


def evolution(e,theme,variant,norm):
    d=e["ADAPTIVE_ENSEMBLE"]
    fresh=e.cohort("adaptive-reserved")
    c,sources=scene(theme,"Ensemble evolution","Experimental Results",
                    "Candidate decisions were frozen before the reserved evaluation. The release remains the scan default.",
                    "ADAPTIVE_ENSEMBLE","FINAL_EVALUATION")
    c.cards([
        ("Original weighted vote", f"Three production components. A cutoff of {e.policy['threshold']:.6f} requires every positive vote."),
        ("Research policies", "Historical optimization, expanded capture-balanced fits, and adaptive calibration and routing trials."),
    ],height=175)
    models=[(RELEASE,fresh.models[RELEASE]),("Optimized ensemble",d["independent"]["results"]["Optimized ensemble"]["profiles"]["Balanced"]),
            (ADAPTIVE,fresh.models[ADAPTIVE])]
    c.table(("Policy","FP","FN","Balanced accuracy","MCC","F1"),
            [(SHORT.get(name,name),f"{r['fp']:,}",f"{r['fn']:,}",rate(r["balanced_accuracy"]),
              f"{r['mcc']:.5f}",rate(r["f1"])) for name,r in models],
            y=528,widths=(.32,.10,.10,.19,.12,.17),row_height=80)
    c.footer(f"Mirai 52-1 plus DNS and web controls, {d['independent']['rows']:,} flows. The adaptive candidate failed the per-behavior recall gate.")
    return c,[{"model":name,"cohort_id":fresh.id,"data":r,
              "inference_seconds":d["independent"]["results"][name]["inference_seconds"]} for name,r in models],sources


def false_positives(e,theme,variant,norm):
    co=e.cohort("diagnostic")
    row=co.models[RELEASE]
    c,sources=scene(theme,"False positives in an imbalanced capture","Experimental Results",
                    f"Kenjiro and Somfy diagnostic rerun  /  {co.classes['1']:,} malicious flows and {co.classes['0']:,} benign flows",
                    "GENERALIZATION_CORRECTION","FINAL_EVALUATION")
    c.stats([("Malicious F1",rate(row["f1"]),"Aggregate score"),
             ("False-positive rate",rate(row["fpr"]),f"{row['fp']:,} of {row['fp']+row['tn']:,} benign"),
             ("Balanced accuracy",rate(row["balanced_accuracy"]),"Equal weight to both labels"),
             ("True negatives",f"{row['tn']:,}","Benign flows cleared")])
    a=e["GENERALIZATION_CORRECTION"]["cohorts"]["diagnostic_rerun"]["results"][RELEASE]["curve"]["thresholds"]
    xs=[(r["fpr"],r["recall"]) for r in a if r.get("fpr") is not None and r.get("recall") is not None]
    c.chart([("Recorded cutoff outcomes",xs),("Production cutoff",[(row["fpr"],row["recall"])])],
            title="Detection and false alerts at measured cutoffs",x_label="False-positive rate",
            y_label="Malicious recall",x_range=(-.04,1.04),y_range=(-.04,1.04),
            x_ticks=[(k,f"{k:.0%}") for k in (0,.25,.5,.75,1)],
            y_ticks=[(k,f"{k:.0%}") for k in (0,.25,.5,.75,1)],y=504,h=380,mode="scatter",target=.01)
    c.footer("The dotted line marks the 1% FPR research target. Investigators would have to review nearly all benign flows.")
    return c,[{"kind":"Operating point",**r} for r in a]+co.rows(),sources


def generalization(e,theme,variant,norm):
    x=e.cohort("diagnostic")
    hist=e.cohort("iot-verified")
    reserved=e.cohort("adaptive-reserved")
    a=x.models[RELEASE]
    baseline=x.classes["1"]/(x.classes["0"]+x.classes["1"])
    rows=[
        ("Kenjiro and Somfy diagnostic","Release vote",x.classes,a["balanced_accuracy"],a["fpr"],a["mcc"]),
        ("Same diagnostic","Always malicious",x.classes,.5,1.0,0.0),
        ("Same diagnostic","Always benign",x.classes,.5,0.0,0.0),
        ("Verified prior IoT holdout","Release vote",hist.classes,hist.models[RELEASE]["balanced_accuracy"],
         hist.models[RELEASE]["fpr"],hist.models[RELEASE]["mcc"]),
        ("Mirai plus DNS and web","Release vote",reserved.classes,reserved.models[RELEASE]["balanced_accuracy"],
         reserved.models[RELEASE]["fpr"],reserved.models[RELEASE]["mcc"]),
    ]
    c,sources=scene(theme,"Generalization across recordings","Experimental Results",
                    "Model results are shown separately for cohorts with different capture environments and class distributions.",
                    "GENERALIZATION_CORRECTION","DATASET_EXPANSION","ADAPTIVE_ENSEMBLE")
    c.table(("Evaluation","Model","Benign","Malicious","Bal. accuracy","FPR","MCC"),
            [(a,b,f"{d['0']:,}",f"{d['1']:,}",rate(f),rate(g),f"{h:.3f}") for a,b,d,f,g,h in rows],
            widths=(.27,.18,.10,.11,.13,.11,.10),row_height=86,font=26)
    c.footer(f"On the Kenjiro/Somfy diagnostic, malicious prevalence was {rate(baseline)}. Always malicious and majority class make identical decisions there.")
    return c,[{"evaluation":a,"model":b,"classes":d,"balanced_accuracy":f,"fpr":g,"mcc":h}
              for a,b,d,f,g,h in rows],sources


def display_table(c, rows):
    records=[(label, f"{row['tp']+row['fn']:,}",f"{row['tp']:,}",f"{row['fn']:,}",
              rate(row["recall"]),f"{row.get('abstained',0):,}") for label,row in rows]
    c.table(("Behavior or subset","Positive support","Detected","Missed","Recall","Abstained"),
            records,widths=(.34,.17,.12,.12,.14,.11),font=27,row_height=86)


def attacks(e,theme,variant,norm):
    a=e["ADAPTIVE_ENSEMBLE"]
    if variant=="behaviors":
        data=a["historical"]["results"]
        family="C&C-HeartBeat"
        short=[("Release · Heartbeat",data[RELEASE]["by_attack"][family]),
               ("Adaptive · Heartbeat",data[ADAPTIVE]["by_attack"][family]),
               ("HGB · Heartbeat",data[HGB]["by_attack"][family]),
               ("Release · File download",data[RELEASE]["by_attack"]["FileDownload"]),
               ("Release · Port scanning",data[RELEASE]["by_attack"]["PartOfAHorizontalPortScan"])]
        subtitle="Published 37,766-flow historical holdout  /  Behavior labels within known capture environments"
        footer=(f"Release pooled recall {rate(data[RELEASE]['profiles']['Balanced']['recall'])}. "
                f"Macro behavior recall {rate(data[RELEASE]['macro_family_recall'])}. Heartbeat and FileDownload have small support.")
    elif variant=="lengths":
        data=a["independent"]["results"][RELEASE]
        short=list(data["by_length"].items())
        subtitle="Reserved Mirai, DNS and web evaluation  /  Release policy  /  Scope by packets per flow"
        footer="Short-flow counts come from this capture mix. They do not establish performance across unrelated attacks."
    else:
        data=a["independent"]["results"][RELEASE]
        short=[("Reserved TCP",data["by_protocol"]["TCP"]),("Reserved UDP",data["by_protocol"]["UDP"])]
        for key in ("Tuesday-bounded.pcapng","Tuesday-late-bounded.pcapng"):
            outcomes=a["diagnostics"][key]["results"]
            short.append(("Release · "+("first FTP slice" if "-late-" not in key else "later FTP slice"),
                          outcomes[RELEASE]["metrics"]))
        subtitle="Reserved TCP and UDP labels plus separate previously inspected CIC FTP-Patator slices"
        footer="The reserved cohort contains no malicious UDP. FTP-Patator slices are cross-environment diagnostics."
    c,sources=scene(theme,"Attack and protocol performance","Experimental Results",subtitle,"ADAPTIVE_ENSEMBLE")
    display_table(c,short)
    c.footer(footer)
    return c,[{"slice":label,"view":variant,**row} for label,row in short],sources


def cases(e,theme,variant,norm):
    a=e["ADAPTIVE_ENSEMBLE"]
    latest=a["diagnostics"]
    raw={item["filename"]:item for item in e["FINAL_REPLAYS"]["diagnostics"]}
    if variant in {"set6","slammer"}:
        f=variant+".pcap"
        row=latest[f]
        res=row["results"]
        counts_=(raw[f]["packets"],row["flows"])
        c,sources=scene(theme,f,"Real PCAP case study",
                        f"{counts_[0]:,} packets  /  {counts_[1]:,} reconstructed flows  /  ML-only diagnostic replay",
                        "ADAPTIVE_ENSEMBLE","FINAL_REPLAYS")
        pairs=[("Release LR",res["Prior Logistic Regression"]["flagged"],"Individual voter"),
               ("Release RF",res["Prior Random Forest"]["flagged"],"Individual voter"),
               ("Release HGB",res["Prior Histogram Gradient Boosting"]["flagged"],"Individual voter"),
               ("Release vote",res[RELEASE]["flagged"],"Production result")]
        c.stats([(name,str(number),detail) for name,number,detail in pairs])
        if variant=="set6":
            cards=[("Why the vote stayed below cutoff",f"The highest fused vote was {res[RELEASE]['score_max']:.6f}. The release required {res[RELEASE]['threshold']:.6f}."),
                   ("Available ground truth","There are no adjudicated per-flow labels. Individual flags are review leads.")]
        else:
            historical = raw[f]
            cards=[("Observed ML result","The malicious singleton received zero flags from the release and adaptive policies."),
                   ("Signature evidence",f"With Suricata enabled separately, {historical['signature_alerts']} signature alerts covered "
                                          f"{historical['signature_only']} flow.")]
        c.cards(cards,y=515,height=268)
        c.footer("Diagnostic comparisons illustrate observed decisions on this file.")
        rows=[{"capture":f,"mode":"ML-only","packets":counts_[0],"flows":counts_[1],
               "model":name,**record} for name,record in res.items()]
        rows += [{"capture":f,"source":"FINAL_REPLAYS.json","capture_sha256":raw[f]["capture_sha256"]}]
        return c,rows,sources
    if variant=="cic":
        rows=[]
        for key,title_ in (("Monday-bounded.pcapng","Monday benign"),("Tuesday-bounded.pcapng","Tuesday FTP-Patator"),
                           ("Tuesday-late-bounded.pcapng","Later FTP-Patator")):
            item=latest[key]
            p=item["provenance"]
            r=item["results"][RELEASE]["metrics"]
            rows.append([title_,p["raw_records"],p["extracted_flows"],item["flows"],r["detected"] if "detected" in r else r["tp"],r["fp"]])
        c,sources=scene(theme,"CIC capture diagnostics","Real PCAP case studies",
                        "Production ML replay  /  Metrics are calculated on the subset matched to reference labels",
                        "ADAPTIVE_ENSEMBLE")
        c.table(("Capture","Packets","Flows","Paired rows","Detected attacks","False positives"),
                [[r[0],*[f"{value:,}" for value in r[1:]]] for r in rows],
                widths=(.27,.14,.13,.14,.17,.15),row_height=105)
        expanded = [latest[key]["results"]["Expanded CIC random_forest"]["metrics"]
                    for key in ("Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng")]
        total = {key:sum(m[key] for m in expanded) for key in ("tp","fn","fp","tn")}
        c.footer(f"Expanded CIC RF detected {total['tp']} of {total['tp']+total['fn']} paired FTP-Patator positives "
                 f"and flagged {total['fp']} of {total['fp']+total['tn']} paired benign flows.")
        return c,[{"capture":key,**latest[key]} for key in latest if "bounded" in key],sources
    if variant=="controls":
        keys=("wireshark-http.pcap","tcpdump-dns-udp.pcap","ordinary-udp-1434.pcap")
        rows=[(key,raw[key]["packets"],raw[key]["flows"],latest[key]["results"][RELEASE]["flagged"]) for key in keys]
        c,sources=scene(theme,"Ordinary traffic controls","Real PCAP case studies",
                        "Production ML predictions on small public trace and ordinary-UDP checks",
                        "FINAL_REPLAYS","ADAPTIVE_ENSEMBLE")
        c.table(("Capture","Packets","Flows","Release flags"),rows,widths=(.43,.19,.16,.22),row_height=105)
        c.footer("These checks are capture-specific diagnostics. The reserved DNS and web scenarios form a separate evaluation.")
        return c,[{"capture":key,"packets":p,"flows":f,"flags":n} for key,p,f,n in rows],sources
    fresh=a["independent"]
    c,sources=scene(theme,"Independent IoT and normal captures","Real PCAP case studies",
                    "Frozen production policy  /  New Mirai recording and separately published normal controls",
                    "ADAPTIVE_ENSEMBLE")
    get=fresh["results"][RELEASE]["by_capture"]
    rows=[]
    for source in fresh["sources"]:
        key=source["capture"]
        measured=get[key]
        packets=source.get("packets",source.get("analyzed_packets"))
        flows=source.get("extracted_flows",source.get("analyzed_flows"))
        rows.append((key,packets,flows,measured["n"],measured["tp"],measured["fp"],measured["fn"]))
    c.table(("Capture","Packets","Flows","Labeled","TP","FP","FN"),
            [(r[0],*[f"{v:,}" for v in r[1:]]) for r in rows],
            widths=(.37,.13,.13,.13,.09,.07,.08),row_height=95)
    c.footer("Mirai labels were matched to flows. The normal DNS and web scenarios use capture-level ground truth.")
    return c,[{"capture":key,**value} for key,value in get.items()],sources


def integrity(e,theme,variant,norm):
    x=e["DATASET_EXPANSION"]
    d=x["integrity"]
    c,sources=scene(theme,"Dataset integrity","Invalidated evaluation",
                    "The Somfy 7-1 alias and a malware capture shared the same analyzed packet prefix.",
                    "DATASET_EXPANSION integrity","GENERALIZATION_CORRECTION")
    c.stats([("Shared flow identities",f"{d['shared_flow_identifiers']:,}","Matched after parsing"),
             ("Conflicting labels",f"{d['label_disagreements']:,}","Same flow, conflicting labels"),
             ("Affected cohort","Invalidated","Somfy 7-1 quarantined")])
    c.cards([("Replacement evaluation","The team excluded the alias and used verified IoT recordings and a separate reserved capture study."),
             ("CIC archive checks",f"Removed {x['cic']['duplicates']:,} exact duplicates and {x['cic']['conflicting_label_rows']:,} rows with contradictory labels.")],
            y=515,height=270)
    c.footer("The contaminated cohort is excluded from model comparisons. The audit record remains available.")
    return c,[{"investigation":"Somfy alias",**d},{"investigation":"CIC archive","duplicates":x["cic"]["duplicates"],
                                               "conflicting_label_rows":x["cic"]["conflicting_label_rows"]}],sources


def efficiency(e,theme,variant,norm):
    a=e["ADAPTIVE_ENSEMBLE"]["independent"]
    c,sources=scene(theme,"Efficiency and runtime","Experimental Results",
                    "Batch inference timings use the same reserved evaluation. Scan times include packet processing.",
                    "ADAPTIVE_ENSEMBLE","EXPERIMENT_EVIDENCE","RESEARCH_VERIFICATION")
    models=[(name,a["results"][name]["inference_seconds"]) for name in (RELEASE,ADAPTIVE,HGB)]
    c.table(("Model","Batch rows","Measured score time"),
            [(SHORT[name],f"{a['rows']:,}",f"{seconds:.3f} s") for name,seconds in models],
            widths=(.54,.20,.26),row_height=75)
    recordings=e["EXPERIMENT_EVIDENCE"]["recorded_inference"]
    mon=recordings["monday"]
    receipt=e.files.get("RESEARCH_VERIFICATION",{}).get("workflow",{}).get("large_capture",{})
    replica = (f"{receipt['packets']:,} packets and {receipt['flows']:,} reconstructed flows in the browser."
               if receipt else "See verified large-capture workflow in the test receipt.")
    c.cards([("Recorded Monday analysis",f"{mon['analysis_seconds']:.3f} s for {mon['flows']:,} flows in the archived grouped HGB run."),
             ("Large-capture check",replica)],y=650,height=215)
    c.footer("Measurement scope and source are included in the export. Use same-run timings for model comparisons.")
    return c,[{"model":k,"inference_seconds":v,"batch_rows":a["rows"]} for k,v in models]+list(recordings.values()),sources


def tests(e,theme,variant,norm):
    r=e.files.get("RESEARCH_VERIFICATION",{})
    pytest=r.get("pytest",{})
    workflow=r.get("workflow",{})
    c,sources=scene(theme,"Tests","Implementation verification",
                    "Regression tests check extraction, inference, evaluation and the analyst workflow.",
                    "RESEARCH_VERIFICATION","tests/integration")
    browser=workflow.get("viewports",[])
    c.stats([("Automated pass count",str(pytest["passed"]) if pytest else "Unavailable","Complete configured suite"),
             ("Browser widths",str(len(browser)) if browser else "Unavailable","Chromium workflow checks"),
             ("Large capture",f"{workflow['large_capture']['packets']:,}" if workflow.get("large_capture") else "Unavailable",
              "Packets processed")],y=310)
    rows=workflow.get("checks",[])
    if rows:
        c.table(("Scenario","Expected","Observed","Result"),
                [(r["scenario"],r["expected"],r["observed"],r["status"]) for r in rows[:5]],
                y=493,widths=(.23,.31,.34,.12),font=23,row_height=70)
    else:
        c.cards([("Verification receipt unavailable","Run the full configured suite and the browser workflow to populate verified outcomes.")],
                y=505,columns=1,height=185)
    c.footer("Regression results establish software behavior. Labeled experiments measure attack detection.")
    return c,[{"pytest":pytest,"workflow":workflow}],sources


def findings(e,theme,variant,norm):
    d=e.cohort("diagnostic").models[RELEASE]
    point=e["ADAPTIVE_LEARNING"]["points"][-1]
    c,sources=scene(theme,"Two findings worth presenting","Experimental Results",
                    "A forensic evaluation needs both class-conditioned errors and a cutoff that transfers beyond fitting.",
                    "GENERALIZATION_CORRECTION","ADAPTIVE_LEARNING")
    c.cards([("High F1 hid benign errors",f"The release scored {rate(d['f1'])} F1 and flagged {rate(d['fpr'])} of benign flows in the Kenjiro/Somfy diagnostic. Balanced accuracy was {rate(d['balanced_accuracy'])}."),
             ("The cutoff changed the size result",f"At 1.58M fitting rows, balanced accuracy rose from {rate(point['fixed']['balanced_accuracy'])} to {rate(point['recalibrated']['balanced_accuracy'])} when we re-estimated the cutoff in development folds.")],
            y=354,height=440)
    c.footer("Discuss the alert burden first, then show how a deployment cutoff can change the interpretation of a larger fit.")
    return c,[{"finding":"Imbalance diagnostic",**d},{"finding":"Fixed CIC holdout threshold comparison",**point}],sources


def limits(e,theme,variant,norm):
    x=e["DATASET_EXPANSION"]["raw"]["training"]
    a=e["ADAPTIVE_ENSEMBLE"]["independent"]["results"][RELEASE]
    c,sources=scene(theme,"Incomplete Goals and Possible Improvements","Discussion",
                    "Research limits and next steps. Use the original approved goal wording for the separate Goals slide.",
                    "ADAPTIVE_ENSEMBLE","DATASET_EXPANSION","docs/MILESTONE_STATUS.md")
    rows=[("Broader generalization","Reserve fresh captures across malware families and real benign environments before selecting changes."),
          ("Malicious UDP and short flows",f"The raw development data contained {x['protocol']['1']['UDP']} malicious UDP flows. The reserved evaluation contained {a['by_protocol']['UDP']['tp']+a['by_protocol']['UDP']['fn']}. The CIC-DDoS2019 download failed at the publisher."),
          ("Forensic review","Use the score and disagreement to prioritize packets. Confirm an incident with capture context and independent evidence."),
          ("Team narration","Record the final narrated presentation and confirm the course submission.")]
    c.cards(rows,y=330,height=247)
    c.footer("The approved Goals slide requires the original proposal or course-staff-approved revision.")
    return c,[{"limitation":name,"description":detail} for name,detail in rows],sources
