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
SCHEMA = 2
FEATURE_SCHEMAS = {"legacy", "raw-pcap-v2", "singleton-packet"}
ROUTES = {
    ("all",), ("multi", "singleton"), ("tcp", "udp"),
    ("tcp-long", "tcp-short", "tcp-singleton", "udp-long", "udp-short", "udp-singleton"),
}


def score_logit(scores):
    return logit(np.clip(scores, 1e-5, 1 - 1e-5))


def required_components(policy):
    return set().union(*(branch["inputs"] for branch in policy["branches"]))


def policy_components(policy):
    if policy and policy["schema"] == SCHEMA:
        return {key: item["bundle"] for key, item in policy["registry"].items()}
    return (policy or {}).get("components", COMPONENTS)


def component_path(directory, bundle):
    root = Path(directory)
    return (root.parent / bundle if bundle.startswith("research/") else root / bundle).with_suffix(".joblib")


def named_component(policy, key):
    if policy["schema"] == SCHEMA:
        return policy["registry"][key]
    return {"bundle": policy_components(policy)[key], "sha256": policy["artifacts"][key]}


def validate_component(policy, key, metadata):
    item = named_component(policy, key)
    identity = "/".join(item["bundle"].split("/")[-2:])
    if (metadata["sha256"] != item["sha256"] or identity != f"{metadata['protocol']}/{metadata['model']}"
            or ("feature_schema" in item and metadata.get("feature_schema", "legacy") != item["feature_schema"])
            or (policy["schema"] == SCHEMA and
                ("anomaly" if item["kind"] == "anomaly" else "supervised") != metadata.get("score_kind", "supervised"))):
        raise ValueError(f"Bundle for {key} does not match the validated policy digest or feature schema.")


def _registry(policy, components):
    registry = policy["registry"]
    if not isinstance(registry, dict) or not registry or not all(
        re.fullmatch(r"[a-z][a-z0-9_]*", key) for key in registry
    ):
        raise ValueError("Invalid registry identifiers.")
    if len(set(item["sha256"] for item in registry.values())) != len(registry):
        raise ValueError("Duplicate model artifact in registry.")
    for key, item in registry.items():
        if (item["role"] not in {"decision", "support"} or
                item["kind"] not in {"flow", "singleton", "anomaly"} or
                item["feature_schema"] not in FEATURE_SCHEMAS or
                (item["feature_schema"] == "singleton-packet") != (item["kind"] == "singleton") or
                (item["kind"] == "anomaly" and
                 (item["role"] != "support" or item["feature_schema"] != "raw-pcap-v2")) or
                not 0 <= item["threshold"] <= 1 or
                not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise ValueError(f"Invalid registry entry for {key}.")
    if required_components(policy) != {key for key in components if registry[key]["role"] == "decision"}:
        raise ValueError("The registry's decision components must match the branches exactly.")


def _valid_calibrator(calibrator):
    method = calibrator["method"]
    if method == "sigmoid":
        return all(math.isfinite(calibrator[key]) for key in ("slope", "intercept"))
    if method == "isotonic":
        x, y = calibrator["x"], calibrator["y"]
        return (len(x) == len(y) and len(x) >= 2 and all(0 <= value <= 1 for value in (*x, *y))
                and all(a < b for a, b in zip(x, x[1:])) and all(a <= b for a, b in zip(y, y[1:])))
    return False


def calibrate_score(values, calibrator):
    if calibrator["method"] == "sigmoid":
        return expit(score_logit(values) * calibrator["slope"] + calibrator["intercept"])
    return np.interp(values, calibrator["x"], calibrator["y"])



def load_policy(directory, *, filename="ensemble.json"):
    path = Path(directory) / filename
    try:
        policy = json.loads(path.read_text())
        if type(policy["schema"]) is not int or policy["schema"] not in {1, SCHEMA} or not 0 <= policy["threshold"] <= 1:
            raise ValueError("Unsupported policy schema or threshold.")
        dynamic = policy["schema"] == SCHEMA
        components = policy_components(policy)
        scopes = tuple(sorted(branch["scope"] for branch in policy["branches"]))
        if scopes not in (ROUTES if dynamic else {("all",), ("multi", "singleton")}):
            raise ValueError("Policy scopes must cover flows exactly once.")
        for branch in policy["branches"]:
            inputs = branch["inputs"]
            if not inputs or len(set(inputs)) != len(inputs) or any(key not in components for key in inputs):
                raise ValueError("Unknown or duplicate policy input.")
            singletons = [key for key in inputs if
                          policy["registry"][key]["kind"] == "singleton"] if dynamic else ["packet"]
            if set(singletons) & set(inputs) and branch["scope"].split("-")[-1] != "singleton":
                raise ValueError("The packet classifier only supports singleton flows.")
            method = branch["method"]
            if method == "linear":
                parameters = [branch["intercept"], *branch["coefficients"]]
                if len(branch["coefficients"]) != len(inputs) or not all(map(math.isfinite, parameters)):
                    raise ValueError("Invalid fitted coefficients.")
            elif dynamic and method == "soft":
                weights = branch["weights"]
                calibrators = branch["calibrators"]
                if (len(weights) != len(inputs) or len(calibrators) != len(inputs)
                        or any(not math.isfinite(weight) or weight < 0 for weight in weights)
                        or not math.isclose(sum(weights), 1) or not all(map(_valid_calibrator, calibrators))):
                    raise ValueError("Invalid soft-vote weights or calibration.")
            elif method in {"vote", "calibrated"}:
                weights = branch["weights"]
                parameters = branch["parameters"]
                expected = 1 if method == "vote" else 2
                if (len(weights) != len(inputs) or len(parameters) != len(inputs)
                        or any(not math.isfinite(weight) or weight < 0 for weight in weights)
                        or not math.isclose(sum(weights), 1)
                        or any(len(row) != expected or not all(map(math.isfinite, row)) for row in parameters)):
                    raise ValueError("Invalid ensemble weights or calibration.")
                if dynamic and method == "vote" and not all(0 <= row[0] <= 1 for row in parameters):
                    raise ValueError("Invalid decision vote threshold.")
            elif method != "raw" or len(inputs) != 1:
                raise ValueError("Unknown ensemble scoring method.")
        if len(required_components(policy)) < 2:
            raise ValueError("The recommended policy requires multiple detection components.")
        if (not isinstance(components, dict) or (not dynamic and set(components) - set(COMPONENTS))
                or not required_components(policy) <= components.keys()
                or not all(re.fullmatch(r"(?:research/)?[a-z0-9_-]+/[a-z0-9_-]+" if dynamic else r"[a-z0-9_-]+/[a-z0-9_-]+", value) for value in components.values())
                or len(set(components.values())) != len(components)):
            raise ValueError("Invalid ensemble bundle paths.")
        if dynamic:
            if not isinstance(policy["version"], str) or not policy["version"].strip():
                raise ValueError("The registered policy must have a version.")
            _registry(policy, components)
        else:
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


def route_policy(policy, singletons, *, protocol=None, packets=None):
    singletons = np.asarray(singletons, dtype=bool)
    scopes = {branch["scope"] for branch in policy["branches"]}
    if scopes == {"all"}:
        return np.repeat("all", len(singletons))
    if scopes == {"multi", "singleton"}:
        return np.where(singletons, "singleton", "multi")
    transport = np.char.lower(np.asarray(protocol, dtype=str))
    transport = np.where(np.isin(transport, ["tcp", "6"]), "tcp",
                         np.where(np.isin(transport, ["udp", "17"]), "udp", "unsupported"))
    if transport.shape != singletons.shape:
        raise ValueError("Protocol routing needs one transport value per flow.")
    if scopes == {"tcp", "udp"}:
        return transport
    counts = np.asarray(packets)
    if counts.shape != singletons.shape:
        raise ValueError("Length routing needs one packet count per flow.")
    suffix = np.where(counts == 1, "-singleton", np.where((2 <= counts) & (counts <= 4), "-short", "-long"))
    return np.where((counts >= 1) & (transport != "unsupported"), np.char.add(transport, suffix), "unsupported")


def score_policy(policy, inputs, singletons, *, protocol=None, packets=None):
    """Return fused scores, with NaN wherever a required component abstained."""
    routes = route_policy(policy, singletons, protocol=protocol, packets=packets)
    output = np.full(len(routes), np.nan)
    for branch in policy["branches"]:
        selected = routes == branch["scope"]
        if not selected.any() or any(key not in inputs for key in branch["inputs"]):
            continue
        matrix = np.column_stack([np.asarray(inputs[key])[selected] for key in branch["inputs"]])
        valid = np.isfinite(matrix).all(axis=1) & ((matrix >= 0) & (matrix <= 1)).all(axis=1)
        rows = matrix[valid]
        method = branch["method"]
        if method == "raw":
            values = rows[:, 0]
        elif method == "linear":
            values = expit(score_logit(rows) @ branch["coefficients"] + branch["intercept"])
        elif method == "soft":
            calibrated = np.column_stack([calibrate_score(column, fit)
                                          for column, fit in zip(rows.T, branch["calibrators"], strict=True)])
            values = calibrated @ branch["weights"]
        else:
            parameters = np.asarray(branch["parameters"])
            if method == "vote":
                votes = rows >= parameters[:, 0]
            else:
                votes = expit(score_logit(rows) * parameters[:, 0] + parameters[:, 1])
            values = votes @ branch["weights"]
        output[np.flatnonzero(selected)[valid]] = np.clip(values, 0, 1)
    return output
