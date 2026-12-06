from pathlib import Path

import pytest

from network_forensics.forensics import local_setup, suricata_config as sc


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("CS565_SURICATA_STATE", str(tmp_path))
    for variable in sc.ENV.values():
        monkeypatch.delenv(variable, raising=False)
    sc._validate.cache_clear()


@pytest.fixture
def engine(tmp_path, monkeypatch):
    executable = tmp_path / "suricata"
    executable.touch()
    executable.chmod(0o700)
    rules = tmp_path / "suricata.rules"
    rules.write_text("unit-test fixture", encoding="utf-8")
    config = tmp_path / "suricata.yaml"
    config.write_text("rule-files: [suricata.rules]\n", encoding="utf-8")
    paths = sc.Paths(executable, config, rules)
    calls = []

    def run(args, timeout):
        calls.append(args)
        if "-V" in args:
            return "This is Suricata version 8.0.8 RELEASE"
        if "--dump-config" in args:
            if Path(args[args.index("-c") + 1]).read_text() == "invalid":
                return ""
            return (
                "outputs.0.eve-log.enabled = yes\n"
                "outputs.0.eve-log.filetype = regular\n"
                "outputs.0.eve-log.filename = eve.json\n"
                "outputs.0.eve-log.types.0 = alert\n"
            )
        assert "-T" in args
        return "Info: detect: 1 rules successfully loaded, 0 rules failed, 0 rules skipped"

    monkeypatch.setattr(sc, "run", run)
    return paths, calls


def test_discovery_finds_brew_yaml_and_declared_rules(tmp_path, engine, monkeypatch):
    paths, _ = engine
    config_dir = tmp_path / "etc/suricata"
    config_dir.mkdir(parents=True)
    config = config_dir / "suricata.yaml"
    config.write_text(f"default-rule-path: {tmp_path}\nrule-files: [suricata.rules]\n")
    monkeypatch.setattr(sc, "brew_prefix", lambda: tmp_path)
    monkeypatch.setattr(sc.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(sc.shutil, "which", lambda name: str(paths.executable) if name == "suricata" else None)
    result = sc.resolve()
    assert result.source == "Platform discovery"
    assert result.ready
    assert result.paths == sc.Paths(paths.executable, config, paths.rules)


def test_saved_configuration_and_rules_provenance_survive_new_process_cache(engine, monkeypatch):
    paths, calls = engine
    first = sc.check(paths, "Platform discovery")
    metadata = {"name": "ET Open fixture", "rules_sha256": first.validation.rules_sha256}
    local_setup.publish(first, metadata)
    sc._validate.cache_clear()
    monkeypatch.setattr(sc, "discover_paths", lambda *args: pytest.fail("Valid saved configuration should win"))
    reloaded = sc.resolve()
    assert reloaded.ready and reloaded.paths == paths and reloaded.provenance == metadata
    assert sc.resolve() == reloaded
    assert len(calls) == 6
    paths.rules.write_text("changed fixture")
    assert sc.resolve().provenance is None
    assert len(calls) == 9


def test_invalid_explicit_config_is_reported_and_never_hidden(engine, monkeypatch, tmp_path):
    paths, _ = engine
    local_setup.publish(sc.check(paths, "Platform discovery"), None)
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("invalid")
    monkeypatch.setenv("CS565_SURICATA_CONFIG", str(invalid))
    result = sc.resolve()
    assert result.paths.config == invalid
    assert result.rules_present and not result.ready
    assert "eve.json" in result.detail


def test_invalid_saved_config_falls_back_to_valid_discovery(engine, tmp_path, monkeypatch):
    paths, _ = engine
    stale = sc.Paths(paths.executable, paths.config, tmp_path / "missing.rules")
    local_setup.publish(sc.check(stale, "Saved local configuration"), None)
    monkeypatch.setattr(sc, "discover_paths", lambda: paths)
    assert sc.resolve().ready and sc.resolve().source == "Platform discovery"
    monkeypatch.setenv("CS565_SURICATA_RULES", str(stale.rules))
    assert not sc.resolve().ready and "missing or empty" in sc.resolve().detail


def test_setup_reuses_valid_settings_without_updating(engine, monkeypatch):
    paths, _ = engine
    local_setup.publish(sc.check(paths, "Managed configuration"), None)
    monkeypatch.setattr(local_setup, "install_rules", lambda refresh: pytest.fail("Rules should not be refreshed"))
    assert local_setup.configure(refresh=False).ready


@pytest.mark.parametrize("summary", ["0 rules successfully loaded, 0 rules failed",
                                     "42 rules successfully loaded, 1 rules failed", "unknown"])
def test_rule_validation_rejects_zero_or_partial_load(summary):
    with pytest.raises(ValueError, match="successful loading"):
        sc.loaded_count(summary)
