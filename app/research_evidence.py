"""Load research exhibits from the recorded experiment partitions."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

ALGORITHMS = {
    "logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
    "hist_gradient_boosting": "Histogram Gradient Boosting",
}
RELEASE = "Prior weighted ensemble"
ADAPTIVE = "Adaptive ensemble"
HGB = "Capture-balanced Histogram Gradient Boosting"
CORE = ("accuracy", "precision", "recall", "f1")
METRICS = dict(zip(CORE, ("Accuracy", "Precision", "Recall", "F1"), strict=True)) | {
    "balanced_accuracy": "Balanced accuracy", "fpr": "False-positive rate", "fnr": "False-negative rate",
    "mcc": "Matthews correlation", "training_seconds": "Training time (s)",
    "specificity": "Specificity", "inference_seconds": "Inference time (s)",
}
FILES = (
    "RESEARCH_INDEX", "RESEARCH_VERIFICATION", "EXPERIMENT_EVIDENCE", "DATASET_EXPANSION",
    "ADAPTIVE_ENSEMBLE", "ADAPTIVE_LEARNING", "ADAPTIVE_TRIALS", "FINAL_REPLAYS", "FINAL_EVALUATION",
    "FINAL_TRIALS", "RAW_ML_STANDARD80", "GENERALIZATION_CORRECTION",
)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def rate(value, places=2):
    if value is None:
        return "Unavailable"
    percentage = value * 100
    if 0 < value < 1 and round(percentage, places) in (0, 100):
        places = max(6, places)
        if round(percentage, places) == 0:
            return "<0.000001%"
        if round(percentage, places) == 100:
            return ">99.999999%"
    return f"{percentage:.{places}f}%"


def counts(score):
    return {key: score[key] for key in ("tn", "fp", "fn", "tp")}


def full_metrics(score):
    a, b, c, d = (score[key] for key in ("tn", "fp", "fn", "tp"))
    return {"fpr": b/(a+b) if a+b else None, "fnr": c/(c+d) if c+d else None,
            "specificity": a/(a+b) if a+b else None,
            "balanced_accuracy": (a/(a+b) + d/(c+d))/2 if a+b and c+d else None,
            "mcc": (a*d-b*c) / ((a+b)*(a+c)*(b+d)*(c+d))**.5 if (a+b)*(a+c)*(b+d)*(c+d) else None,
            "abstained": 0, **score}


@dataclass(frozen=True)
class Cohort:
    id: str
    title: str
    partition: str
    classes: dict
    models: dict
    source: str
    artifacts: dict

    def __post_init__(self):
        for name, row in self.models.items():
            if (row["tn"] + row["fp"] > self.classes.get("0", 0)
                    or row["fn"] + row["tp"] > self.classes.get("1", 0)):
                raise ValueError(f"Confusion counts for {name} exceed {self.id} class support.")

    @property
    def description(self):
        return (f"{self.title}  /  {self.partition}  /  "
                f"{self.classes.get('0', 0):,} benign · {self.classes.get('1', 0):,} malicious")

    def rows(self):
        return [{"cohort_id": self.id, "dataset": self.title, "partition": self.partition,
                 "benign_support": self.classes.get("0", 0), "malicious_support": self.classes.get("1", 0),
                 "model": name, "artifact": self.artifacts.get(name), "source": self.source, **score}
                for name, score in self.models.items()]


COHORTS = {
    "cic-standard": "Original standard CIC",
    "cic-grouped": "Original grouped CIC",
    "cic-expanded": "Expanded CIC",
    "raw-80": "Raw capture 80/20",
    "iot-verified": "Verified independent IoT",
    "adaptive-reserved": "Latest reserved adaptive evaluation",
}


@dataclass
class Evidence:
    files: dict
    policy: dict
    policy_sha256: str

    def __getitem__(self, name):
        return self.files[name]

    def cohort(self, key):
        if key.startswith("cic-") and key != "cic-expanded":
            source = "EXPERIMENT_EVIDENCE"
            variant = key.removeprefix("cic-")
            data = self[source]["study"]["protocols"][variant]
            parts = {"standard": "Stratified 80/20 holdout", "grouped": "Rounded-feature-grouped holdout"}
            models = {ALGORITHMS[v["model"]]: full_metrics(v["test_selected"]) for v in data["models"]}
            ids = {name: f"CIC original {variant} / 21 features" for name in models}
            return Cohort(key, "CIC-IDS2017", parts[variant], data["test_labels"], models, source+".json", ids)
        if key == "raw-80":
            source = "RAW_ML_STANDARD80"
            data = self[source]
            models = {ALGORITHMS[name]: full_metrics(v["holdout"]["metrics"]) for name, v in data["models"].items()}
            first = next(iter(models.values()))
            classes = {"0": first["tn"]+first["fp"], "1": first["fn"]+first["tp"]}
            return Cohort(key, "IoT-23v2 development pool", "Stratified 80/20 holdout", classes, models,
                          source+".json", dict.fromkeys(models, "Raw PCAP v2 / 80:20 refit"))
        if key == "cic-expanded":
            source = "DATASET_EXPANSION"
            data = self[source]["cohorts"]["expanded_cic_common"]
            names = ["Expanded CIC "+label for label in ALGORITHMS.values()]
            ids = {name: self[source]["models"][name]["artifact"] for name in names}
        elif key == "iot-verified":
            source = "DATASET_EXPANSION"
            data = self[source]["cohorts"]["expansion_fresh"]
            names = [RELEASE, "Capture-balanced research ensemble", HGB]
            ids = {RELEASE: self.policy_sha256, **{name: self[source]["models"][name]["artifact"] for name in names[1:]}}
        elif key == "diagnostic":
            source = "GENERALIZATION_CORRECTION"
            data = self[source]["cohorts"]["diagnostic_rerun"]
            names = [RELEASE, "Optimized ensemble", "Grouped generalization candidate"]
            ids = {RELEASE: self.policy_sha256, "Optimized ensemble": "Historical optimized policy",
                   "Grouped generalization candidate": self[source]["models"]["Grouped generalization candidate"]["artifact"]}
        else:
            if key not in {"adaptive-reserved", "adaptive-historical"}:
                raise KeyError(f"Unknown research cohort {key}")
            source = "ADAPTIVE_ENSEMBLE"
            data = self[source]["independent" if key == "adaptive-reserved" else "historical"]
            names = [RELEASE, ADAPTIVE, HGB]
            ids = {RELEASE: self.policy_sha256, ADAPTIVE: self[source]["frozen"]["policy_sha256"],
                   HGB: self["DATASET_EXPANSION"]["models"][HGB]["artifact"]}
            if key == "adaptive-reserved":
                data = {**data, "label": "Mirai 52-1, university DNS and controlled web",
                        "protocol": "Reserved capture evaluation"}
            else:
                data = {**data, "label": "Verified earlier IoT-23v2 recordings", "protocol": "Historical comparison",
                        "classes": self["DATASET_EXPANSION"]["cohorts"]["expansion_fresh"]["classes"]}
        return Cohort(key, data["label"], data["protocol"], data["classes"],
                      {name: data["results"][name]["profiles"]["Balanced"] for name in names}, source+".json", ids)


def load(folder, model_root):
    files = {}
    for name in FILES:
        path = Path(folder) / f"{name}.json"
        if path.is_file():
            files[name] = read(path)
    mandatory = {"RESEARCH_INDEX", "DATASET_EXPANSION", "ADAPTIVE_ENSEMBLE", "ADAPTIVE_LEARNING",
                 "ADAPTIVE_TRIALS", "FINAL_EVALUATION", "FINAL_TRIALS", "FINAL_REPLAYS",
                 "GENERALIZATION_CORRECTION", "EXPERIMENT_EVIDENCE", "RAW_ML_STANDARD80"}
    if not mandatory <= files.keys() or any(files[name].get("schema") != 1 for name in
            ("RESEARCH_INDEX", "DATASET_EXPANSION", "ADAPTIVE_ENSEMBLE", "ADAPTIVE_LEARNING", "ADAPTIVE_TRIALS")):
        raise ValueError("Missing or incompatible research evidence.")
    archive = Path(folder).resolve().parents[1] / "models" / "release"
    policy_file = archive / "ensemble.json"
    policy_sha256 = sha256(policy_file.read_bytes()).hexdigest()
    candidate_sha256 = sha256((archive / "ensemble-adaptive.json").read_bytes()).hexdigest()
    if (files["FINAL_EVALUATION"]["policy_sha256"] != policy_sha256
            or files["DATASET_EXPANSION"]["policy_sha256"] != policy_sha256
            or any(candidate_sha256 != item for item in (files["ADAPTIVE_TRIALS"]["policy_sha256"],
                                                        files["ADAPTIVE_ENSEMBLE"]["frozen"]["policy_sha256"]))):
        raise ValueError("Published measurements and archived policies have different identities.")
    if Path(model_root).resolve() != archive:
        files["custom_model_directory"] = True
    return Evidence(files, read(policy_file), policy_sha256)
