"""Command-line provisioning for this checkout's offline detection engines."""

import argparse
from datetime import UTC, datetime
from importlib import import_module
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import NamedTemporaryFile, mkdtemp

import yaml

from network_forensics.data.cicids import file_sha256
from network_forensics.forensics import suricata_config as sc
from network_forensics.evaluation.performance import load_evaluation
from network_forensics.inference.ensemble import load_policy, policy_components
from network_forensics.models.artifacts import load_model

RULESET = "Emerging Threats Open"
RULESET_URL = "https://rules.emergingthreats.net/open/"
# Offline captures can contain public and private addresses. Excluding multicast
# keeps explicitly negated HOME_NET rules valid.
OFFLINE_HOME_NET = "[0.0.0.0/0,::/0,!224.0.0.0/4,!ff00::/8]"
RELEASE = sc.ROOT / "models" / "release"
RELEASE_MODELS = {"logistic_regression", "random_forest", "hist_gradient_boosting"}
RELEASE_BUNDLES = {(protocol, model) for protocol in ("grouped", "raw-pcap") for model in RELEASE_MODELS} | {
    ("mixed-pcap", "random_forest"), ("singleton", "hist_gradient_boosting"), ("anomaly", "isolation_forest"),
}


def check_models():
    import streamlit

    import_module("app.main")

    directory = Path(os.environ.get("CS565_MODELS", RELEASE)).expanduser().resolve()
    bundles = set()
    digests = {}
    for artifact in sorted(directory.glob("*/*.joblib")):
        _, metadata = load_model(artifact)
        if (artifact.parent.name, artifact.stem) != (metadata["protocol"], metadata["model"]):
            raise ValueError(f"Model identity does not match the bundle path for {artifact.name}.")
        bundles.add((artifact.parent.name, artifact.stem))
        digests[f"{artifact.parent.name}/{artifact.stem}"] = metadata["sha256"]
    missing = RELEASE_BUNDLES - bundles if directory == RELEASE else set()
    if missing or not bundles:
        raise ValueError(f"Missing compatible model bundles in {directory}. Restore the release artifacts "
                         "and JSON sidecars or set CS565_MODELS to a trusted bundle directory.")
    if directory == RELEASE or (directory / "ensemble.json").is_file():
        policy = load_policy(directory)
        if any(digests.get(path) != policy["artifacts"][key] for key, path in policy_components(policy).items()):
            raise ValueError("Ensemble artifact digests do not match. Restore the validated release bundles.")
        print(f"Recommended ensemble ready · {len(bundles)} validated model bundles · Streamlit {streamlit.__version__}")
        if directory == RELEASE:
            evaluation, trials = load_evaluation(sc.ROOT / "reports/paper")
            if evaluation["policy_sha256"] != file_sha256(directory / "ensemble.json"):
                raise ValueError("Evaluation results do not match the bundled ensemble policy.")
            candidate = load_policy(directory, filename="ensemble-optimized.json")
            if any(digests.get(path) != candidate["artifacts"][key] for key, path in policy_components(candidate).items()):
                raise ValueError("Optimization research bundle digests do not match their policy.")
            print(f"Research results ready · {len(trials['trials'])} optimization trials")
    else:
        print(f"Manual model set · {len(bundles)} validated bundles · Streamlit {streamlit.__version__}")


def render_config(template, bundle):
    config = yaml.safe_load(template.read_text(encoding="utf-8"))
    config["vars"]["address-groups"].update(HOME_NET=OFFLINE_HOME_NET, EXTERNAL_NET="any")
    config.update({
        "default-rule-path": str(bundle), "rule-files": ["suricata.rules"],
        "default-log-dir": ".",
        "outputs": [{"eve-log": {
            "enabled": "yes", "filetype": "regular", "filename": "eve.json",
            "threaded": "no", "types": ["alert"],
        }}],
        "unix-command": {"enabled": "no"},
    })
    if (bundle / "classification.config").is_file():
        config["classification-file"] = str(bundle / "classification.config")
    # Keep the vendor's reference definitions with the rules snapshot.
    for name in ("classification-file", "reference-config-file", "threshold-file"):
        if name in config:
            declared = Path(config[name])
            source = template.parent / declared
            if declared.is_absolute() and not source.is_file():
                source = template.parent / declared.name
            target = bundle / source.name
            if source.is_file() and source != target:
                shutil.copyfile(source, target)
                config[name] = str(target)
    path = bundle / "suricata.yaml"
    path.write_text("%YAML 1.1\n---\n" + yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def publish(result, provenance):
    state = sc.state_dir()
    data = {
        "schema": 1,
        "paths": {name: str(getattr(result.paths, name).relative_to(state)
                            if getattr(result.paths, name).is_relative_to(state)
                            else getattr(result.paths, name)) for name in sc.ENV},
        "provenance": provenance,
    }
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=state, delete=False) as staging:
        path = Path(staging.name)
        try:
            json.dump(data, staging, indent=2)
            staging.write("\n")
            staging.flush()
            os.replace(path, state / "config.json")
        finally:
            path.unlink(missing_ok=True)


def install_rules(refresh):
    found = sc.discover_paths()
    if not found.executable or not found.config:
        raise ValueError("Cannot find the Suricata binary or its packaged YAML. Check the platform installation.")
    adjacent = found.executable.with_name("suricata-update")
    updater = shutil.which("suricata-update") or (str(adjacent) if os.access(adjacent, os.X_OK) else None)
    if not updater:
        raise ValueError("suricata-update is missing. Re-run ./scripts/setup.sh.")
    state = sc.state_dir()
    bundles = state / "bundles"
    bundles.mkdir(parents=True, exist_ok=True, mode=0o700)
    bundle = Path(mkdtemp(prefix="et-open-", dir=bundles))
    try:
        updater_config = bundle / "updater.yaml"
        updater_config.write_text("{}\n", encoding="utf-8")
        update_data = state / "update"
        args = [
            updater, "--data-dir", str(update_data), "--config", str(updater_config),
            "--output", str(bundle), "--suricata", str(found.executable),
            "--suricata-conf", str(found.config), "--no-test", "--no-reload", "--fail",
        ]
        if refresh:
            args.append("--force")
        output = sc.run(args, 300)
        (bundle / "suricata-update.log").write_text(output, encoding="utf-8")
        source_url = re.search(r"https://rules\.emergingthreats\.net/open/[^\s]+?\.tar\.gz", output)
        config = render_config(found.config, bundle)
        result = sc.check(sc.Paths(found.executable, config, bundle / "suricata.rules"), "Managed configuration")
        if not result.ready:
            raise ValueError(result.detail)
        provenance = {
            "name": RULESET,
            "source_url": source_url[0] if source_url else RULESET_URL,
            "distribution_rules": "Suricata event rules merged by suricata-update",
            "updater": sc.run([updater, "-V"], 10).strip(),
            "installed_utc": datetime.now(UTC).isoformat(),
            "network_scope": f"HOME_NET={OFFLINE_HOME_NET}, EXTERNAL_NET=any",
            "rules_sha256": result.validation.rules_sha256,
        }
        archives = list(update_data.glob("update/cache/*-emerging.rules.tar.gz"))
        if len(archives) == 1:
            provenance["archive_sha256"] = file_sha256(archives[0])
        publish(result, provenance)
        return sc.check(result.paths, "Saved local configuration", provenance)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, yaml.YAMLError):
        shutil.rmtree(bundle)
        raise


def configure(refresh):
    if sc.explicit_paths() != sc.Paths():
        if refresh:
            raise ValueError("Unset the CS565_SURICATA_* path overrides to refresh the project-managed rules.")
        return sc.resolve()
    paths, provenance = sc.saved_record()
    if not refresh and paths != sc.Paths():
        existing = sc.check(paths, "Saved local configuration", provenance)
        if existing.ready:
            return existing
    print("Downloading and validating Emerging Threats Open rules...", flush=True)
    return install_rules(refresh)


def print_readiness(result):
    print(f"Suricata {'ready' if result.ready else 'unavailable'} · {result.source}")
    for name in sc.ENV:
        print(f"  {name}: {getattr(result.paths, name) or 'missing'}")
    if result.version:
        print(f"  version: {result.version}")
    if result.ready:
        print(f"  rules loaded: {result.validation.rules_loaded:,}")
        print(f"  rules SHA-256: {result.validation.rules_sha256}")
        if result.provenance:
            print(f"  source: {result.provenance['source_url']}")
    print(f"  {result.detail}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["models", "check", "configure", "update"])
    args = parser.parse_args()
    try:
        if args.action == "models":
            check_models()
            return 0
        result = sc.resolve() if args.action == "check" else configure(args.action == "update")
        print_readiness(result)
        return 0 if result.ready else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, yaml.YAMLError) as error:
        print(f"Setup error: {sc.command_error(error)}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
