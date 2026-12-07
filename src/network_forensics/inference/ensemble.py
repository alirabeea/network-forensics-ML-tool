"""Score a frozen ensemble policy without using signature evidence."""

import json
import math
from pathlib import Path
import re

import numpy as np
from scipy.special import expit, logit

COMPONENTS = {
    "lr": "raw-pcap/logistic_regression",
    "forest": "mixed-pcap/random_forest",
    "boost": "raw-pcap/hist_gradient_boosting",
    "packet": "singleton/hist_gradient_boosting",
    "anomaly": "anomaly/isolation_forest",
}
SCHEMA = 1


def score_logit(scores):
    return logit(np.clip(scores, 1e-5, 1 - 1e-5))


def required_components(policy):
    return set().union(*(branch["inputs"] for branch in policy["branches"]))


def policy_components(policy):
    return (policy or {}).get("components", COMPONENTS)


def load_policy(directory, *, filename="ensemble.json"):
    path = Path(directory) / filename
    try:
        policy = json.loads(path.read_text())
        if policy["schema"] != SCHEMA or not 0 <= policy["threshold"] <= 1:
            raise ValueError("Unsupported policy schema or threshold.")
        scopes = sorted(branch["scope"] for branch in policy["branches"])
        if scopes not in (["all"], ["multi", "singleton"]):
            raise ValueError("Policy scopes must cover flows exactly once.")
        for branch in policy["branches"]:
            inputs = branch["inputs"]
            if not inputs or len(set(inputs)) != len(inputs) or any(key not in COMPONENTS for key in inputs):
                raise ValueError("Unknown or duplicate policy input.")
            if "packet" in inputs and branch["scope"] != "singleton":
                raise ValueError("The packet classifier only supports singleton flows.")
            method = branch["method"]
            if method == "linear":
                parameters = [branch["intercept"], *branch["coefficients"]]
                if len(branch["coefficients"]) != len(inputs) or not all(map(math.isfinite, parameters)):
                    raise ValueError("Invalid fitted coefficients.")
            elif method in {"vote", "calibrated"}:
                weights = branch["weights"]
                parameters = branch["parameters"]
                expected = 1 if method == "vote" else 2
                if (len(weights) != len(inputs) or len(parameters) != len(inputs)
                        or any(not math.isfinite(weight) or weight < 0 for weight in weights)
                        or not math.isclose(sum(weights), 1)
                        or any(len(row) != expected or not all(map(math.isfinite, row)) for row in parameters)):
                    raise ValueError("Invalid ensemble weights or calibration.")
            elif method != "raw" or len(inputs) != 1:
                raise ValueError("Unknown ensemble scoring method.")
        if len(required_components(policy)) < 2:
            raise ValueError("The recommended policy requires multiple detection components.")
        components = policy_components(policy)
        if (not isinstance(components, dict) or set(components) - set(COMPONENTS)
                or not required_components(policy) <= components.keys()
                or not all(re.fullmatch(r"[a-z0-9_-]+/[a-z0-9_-]+", value) for value in components.values())
                or len(set(components.values())) != len(components)):
            raise ValueError("Invalid ensemble bundle paths.")
        for key in components:
            if not re.fullmatch(r"[0-9a-f]{64}", policy["artifacts"][key]):
                raise ValueError(f"Invalid bundle digest for {key}.")
        if "profiles" in policy:
            profiles = policy["profiles"]
            if (set(profiles) != {"Balanced", "High Sensitivity", "Low False Positives"}
                    or any(not 0 <= item["threshold"] <= 1 for item in profiles.values())
                    or profiles["Balanced"]["threshold"] != policy["threshold"]):
                raise ValueError("Invalid operating profiles.")
        return policy
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"Cannot load the recommended ensemble policy ({path.name}): {error}") from error


def score_policy(policy, inputs, singletons):
    """Return fused scores, with NaN wherever a required component abstained."""
    singletons = np.asarray(singletons, dtype=bool)
    output = np.full(len(singletons), np.nan)
    for branch in policy["branches"]:
        scope = branch["scope"]
        selected = np.ones(len(singletons), dtype=bool) if scope == "all" else (
            singletons if scope == "singleton" else ~singletons
        )
        if not selected.any() or any(key not in inputs for key in branch["inputs"]):
            continue
        matrix = np.column_stack([inputs[key][selected] for key in branch["inputs"]])
        valid = np.isfinite(matrix).all(axis=1) & ((matrix >= 0) & (matrix <= 1)).all(axis=1)
        rows = matrix[valid]
        method = branch["method"]
        if method == "raw":
            values = rows[:, 0]
        elif method == "linear":
            values = expit(score_logit(rows) @ branch["coefficients"] + branch["intercept"])
        else:
            parameters = np.asarray(branch["parameters"])
            if method == "vote":
                votes = rows >= parameters[:, 0]
            else:
                votes = expit(score_logit(rows) * parameters[:, 0] + parameters[:, 1])
            values = votes @ branch["weights"]
        output[np.flatnonzero(selected)[valid]] = np.clip(values, 0, 1)
    return output
