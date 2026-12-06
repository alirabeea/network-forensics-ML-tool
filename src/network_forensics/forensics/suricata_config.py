"""Resolve and validate the trusted local Suricata configuration."""

from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

import yaml

from network_forensics.data.cicids import file_sha256

ROOT = Path(__file__).resolve().parents[3]
ENV = {
    "executable": "CS565_SURICATA_EXECUTABLE",
    "config": "CS565_SURICATA_CONFIG",
    "rules": "CS565_SURICATA_RULES",
}
RECOVERY = "Run ./scripts/setup.sh or check the CS565_SURICATA_* overrides, then restart the app."


@dataclass(frozen=True)
class Paths:
    executable: Path | None = None
    config: Path | None = None
    rules: Path | None = None


@dataclass(frozen=True)
class Validation:
    version: str
    rules_loaded: int
    config_sha256: str
    rules_sha256: str


@dataclass(frozen=True)
class Readiness:
    paths: Paths
    source: str
    detail: str
    rules_present: bool = False
    validation: Validation | None = None
    provenance: dict | None = None
    version: str | None = None

    @property
    def ready(self):
        return self.validation is not None


def state_dir():
    return Path(os.environ.get("CS565_SURICATA_STATE", ROOT / ".runtime" / "suricata")).expanduser().absolute()


def run(args, timeout):
    return subprocess.run(args, text=True, errors="replace", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout, check=True).stdout


def command_error(error):
    if isinstance(error, subprocess.CalledProcessError):
        lines = (error.stdout or "").splitlines()
        errors = [line for line in lines if "Error" in line or "error" in line]
        tail = " ".join((errors or lines)[-4:])
        return f"Suricata exited with status {error.returncode}. {tail}"
    return str(error)


def brew_prefix():
    brew = shutil.which("brew")
    if brew is None:
        return None
    try:
        return Path(run([brew, "--prefix"], 5).strip())
    except (OSError, subprocess.SubprocessError):
        return None


def _first(paths, *, executable=False):
    return next((path for path in paths if path.is_file() and
                 (not executable or os.access(path, os.X_OK))), None)


def _configured_rules(config):
    if config is None:
        return None
    try:
        document = yaml.safe_load(config.read_text(encoding="utf-8"))
        files = document.get("rule-files", [])
        if len(files) == 1 and isinstance(files[0], str):
            folder = Path(document.get("default-rule-path") or config.parent)
            return config.parent / folder / files[0]
    except (AttributeError, OSError, ValueError, TypeError, yaml.YAMLError):
        pass
    return None


def discover_paths(overrides=Paths()):
    prefix = brew_prefix() if platform.system() == "Darwin" else None
    documented = [Path("/etc/suricata"), Path("/usr/local/etc/suricata")]
    if platform.system() == "Darwin":
        documented = [Path("/opt/homebrew/etc/suricata"), *documented]
    folders = ([prefix / "etc/suricata"] if prefix else []) + documented
    binary = shutil.which("suricata")
    executable = overrides.executable or (Path(binary) if binary else _first([
        folder.parent.parent / "bin/suricata" for folder in folders
    ] + [Path("/usr/bin/suricata"), Path("/usr/sbin/suricata")], executable=True))
    config = overrides.config or _first([folder / "suricata.yaml" for folder in folders])
    declared = _configured_rules(config)
    rules = overrides.rules or _first(([declared] if declared else []) +
                                     ([prefix / "var/lib/suricata/rules/suricata.rules"] if prefix else []) +
                                     [Path("/var/lib/suricata/rules/suricata.rules")])
    return Paths(executable, config, rules)


def saved_record():
    try:
        data = json.loads((state_dir() / "config.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != 1:
            raise ValueError("Unrecognized local Suricata settings")
        paths = Paths(**{key: state_dir() / data["paths"][key] for key in ENV})
        provenance = data.get("provenance")
        if provenance is not None and not isinstance(provenance, dict):
            raise ValueError("Invalid rules provenance")
        return paths, provenance
    except (OSError, TypeError, KeyError, ValueError):
        return Paths(), None


def explicit_paths():
    values = {}
    for name, variable in ENV.items():
        if value := os.getenv(variable):
            if name == "executable":
                value = shutil.which(value) or value
            values[name] = Path(value).expanduser().absolute()
    return Paths(**values)


def _overlay(explicit, defaults):
    return Paths(*(getattr(explicit, name) or getattr(defaults, name) for name in ENV))


def command(paths, directory, *, rules=None):
    return [str(paths.executable), "-c", str(paths.config), "-S", str(rules or paths.rules),
            "-l", str(directory), "-v", "--init-errors-fatal",
            "--set", f"default-log-dir={directory}", "--set", "unix-command.enabled=no"]


def loaded_count(output):
    match = re.search(r"(\d+) rules successfully loaded,\s*(\d+) rules failed", output)
    if not match or int(match[1]) == 0 or int(match[2]) != 0:
        raise ValueError("Suricata did not report successful loading of a nonempty ruleset with zero failed rules.")
    return int(match[1])


def _check_eve(dump):
    entries = dict(line.split(" = ", 1) for line in dump.splitlines() if " = " in line)
    active = [key.removesuffix(".enabled") for key, value in entries.items()
              if re.fullmatch(r"outputs\.\d+\.eve-log\.enabled", key) and value in {"yes", "true", "on", "1"}]
    if len(active) == 1:
        eve = active[0]
        if (entries.get(eve + ".filetype") == "regular"
                and entries.get(eve + ".filename") == "eve.json"
                and entries.get(eve + ".threaded", "no") in {"no", "false", "off", "0"}
                and not entries.get(eve + ".prefix")
                and any(re.fullmatch(re.escape(eve) + r"\.types\.\d+", key) and value == "alert"
                        for key, value in entries.items())):
            return
    raise ValueError("Enable one regular, unthreaded eve.json output with alert events and no prefix.")


def _fingerprint(path):
    try:
        stat = path.stat()
        return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
    except OSError:
        return None


@lru_cache(maxsize=8)
def _validate(paths, fingerprints):
    engine, config, rules = paths.executable, paths.config, paths.rules
    rules_present = bool(rules and rules.is_file() and fingerprints[2][1]) if fingerprints[2] else False
    version = None
    try:
        if engine is None or not engine.is_file() or not os.access(engine, os.X_OK):
            raise ValueError("Suricata executable is missing or cannot be executed.")
        version = run([str(engine), "-V"], 10).strip()
        if config is None or not config.is_file():
            raise ValueError("Suricata YAML configuration is missing.")
        if not rules_present:
            raise ValueError("Suricata rules file is missing or empty.")
        with TemporaryDirectory(prefix="cs565-validate-") as scratch:
            base = command(paths, Path(scratch))
            _check_eve(run([*base, "--dump-config"], 15))
            count = loaded_count(run([*base, "-T"], 90))
        result = Validation(version, count, file_sha256(config), file_sha256(rules))
        if tuple(_fingerprint(path) if path else None for path in (engine, config, rules)) != fingerprints:
            raise ValueError("The executable, YAML, or rules changed during validation. Retry.")
        return result, rules_present, version, "Configuration and rules validated."
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return None, rules_present, version, f"{command_error(error)} {RECOVERY}"


def check(paths, source, provenance=None):
    fingerprints = tuple(_fingerprint(path) if path else None for path in (paths.executable, paths.config, paths.rules))
    validation, present, version, detail = _validate(paths, fingerprints)
    if provenance and (not validation or provenance.get("rules_sha256") != validation.rules_sha256):
        provenance = None
    return Readiness(paths, source, detail, present, validation, provenance, version)


def resolve():
    explicit = explicit_paths()
    saved, provenance = saved_record()
    if explicit != Paths():
        if explicit.config and not explicit.rules:
            declared = _configured_rules(explicit.config)
            if declared:
                explicit = Paths(explicit.executable, explicit.config, declared)
        paths = _overlay(explicit, saved)
        if None in (paths.executable, paths.config, paths.rules):
            paths = discover_paths(paths)
        return check(paths, "Environment overrides", provenance)
    if saved != Paths():
        result = check(saved, "Saved local configuration", provenance)
        if result.ready:
            return result
        fallback = check(discover_paths(), "Platform discovery")
        return fallback if fallback.ready else result
    return check(discover_paths(), "Platform discovery")
