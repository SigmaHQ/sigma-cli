import importlib.metadata
import os
import subprocess
from uuid import uuid4

import pytest
from click.testing import CliRunner
from packaging.version import Version
from sigma.plugins import SigmaPlugin, SigmaPluginDirectory

import sigma.cli.plugin
import sigma.plugins
from sigma.cli.plugin import (
    plugin_group,
    list_plugins,
    install_plugin,
    uninstall_plugin,
    upgrade_plugin,
)

SPLUNK_UUID = "4af37b53-f1ec-4567-8017-2fb9315397a1"


def _plugin_entry(identifier, plugin_type, state, description):
    return {
        "id": identifier,
        "type": plugin_type,
        "state": state,
        "description": description,
        "package": f"pysigma-{plugin_type}-{identifier}",
        "project-url": "",
        "report-issue-url": "",
        "pysigma-version": ">=1.0.0",
    }


@pytest.fixture
def plugin_directory(monkeypatch):
    """Replace the online plugin directory and the PyPI compatibility lookup."""
    directory = SigmaPluginDirectory.from_dict(
        {
            "plugins": {
                SPLUNK_UUID: _plugin_entry("splunk", "backend", "stable", "Splunk backend"),
                str(uuid4()): _plugin_entry(
                    "testing-backend", "backend", "testing", "Backend in testing"
                ),
                str(uuid4()): _plugin_entry(
                    "sysmon", "pipeline", "stable", "Sysmon pipeline"
                ),
            }
        }
    )
    monkeypatch.setattr(
        SigmaPluginDirectory, "default_plugin_directory", lambda: directory
    )
    monkeypatch.setattr(SigmaPlugin, "find_compatible_version", lambda self: "1.2.3")
    return directory


@pytest.fixture
def pip_calls(monkeypatch):
    """Record pip invocations instead of running them."""
    calls = []
    monkeypatch.setattr(subprocess, "check_call", lambda args: calls.append(args))
    monkeypatch.setattr(sigma.cli.plugin, "check_pysigma_command", lambda: None)
    return calls


def test_plugin_help():
    cli = CliRunner()
    result = cli.invoke(plugin_group, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_plugin_list_help():
    cli = CliRunner()
    result = cli.invoke(list_plugins, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_plugin_install_help():
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_plugin_uninstall_help():
    cli = CliRunner()
    result = cli.invoke(uninstall_plugin, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_plugin_list(plugin_directory):
    cli = CliRunner()
    plugin_list = cli.invoke(list_plugins)
    assert plugin_list.exit_code == 0
    for identifier in ("splunk", "testing-backend", "sysmon"):
        assert identifier in plugin_list.output


def test_plugin_list_filtered(plugin_directory):
    cli = CliRunner()
    plugin_list_filtered = cli.invoke(list_plugins, ["-t", "backend", "-s", "stable"])
    assert plugin_list_filtered.exit_code == 0
    assert "splunk" in plugin_list_filtered.output
    assert "testing-backend" not in plugin_list_filtered.output
    assert "sysmon" not in plugin_list_filtered.output


def test_plugin_list_search(plugin_directory):
    cli = CliRunner()
    plugin_list_search = cli.invoke(list_plugins, ["Sysmon"])
    assert plugin_list_search.exit_code == 0
    assert "sysmon" in plugin_list_search.output
    assert "splunk" not in plugin_list_search.output
    assert "testing-backend" not in plugin_list_search.output


def test_plugin_show_help():
    cli = CliRunner()
    result = cli.invoke(plugin_group, ["show", "--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_plugin_show_identifier(plugin_directory):
    cli = CliRunner()
    plugin_show = cli.invoke(plugin_group, ["show", "splunk"])
    assert plugin_show.exit_code == 0
    assert "Splunk" in plugin_show.output


@pytest.mark.parametrize(
    "compatible,expected", [(True, "yes"), (False, "no"), (None, "unknown")]
)
def test_plugin_show_compatibility(plugin_directory, monkeypatch, compatible, expected):
    monkeypatch.setattr(SigmaPlugin, "is_compatible", lambda self: compatible)
    result = CliRunner().invoke(plugin_group, ["show", "splunk"])
    assert result.exit_code == 0
    row = next(line for line in result.output.splitlines() if "Compatible?" in line)
    assert row.split("|")[2].strip() == expected


def test_plugin_show_nonexisting(plugin_directory):
    cli = CliRunner()
    plugin_show = cli.invoke(plugin_group, ["show", "notexisting"])
    assert plugin_show.exit_code != 0
    assert "error" in plugin_show.output.lower()


def test_plugin_show_uuid(plugin_directory):
    cli = CliRunner()
    plugin_show = cli.invoke(plugin_group, ["show", "-u", SPLUNK_UUID])
    assert plugin_show.exit_code == 0
    assert "Splunk" in plugin_show.output


def test_plugin_install_notexisting(plugin_directory):
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["notexisting"])
    assert result.exit_code != 0
    assert "error" in result.output.lower()


def test_plugin_install(plugin_directory, pip_calls):
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["-f", "splunk"])
    assert result.exit_code == 0
    assert "Successfully installed" in result.output
    assert len(pip_calls) == 1
    assert "install" in pip_calls[0]
    assert pip_calls[0][-1] == "pysigma-backend-splunk==1.2.3"


def test_plugin_uninstall(plugin_directory, pip_calls):
    cli = CliRunner()
    result = cli.invoke(uninstall_plugin, ["splunk"])
    assert result.exit_code == 0
    assert "Successfully uninstalled" in result.output
    assert len(pip_calls) == 1
    assert pip_calls[0][-3:] == ["uninstall", "-y", "pysigma-backend-splunk"]


@pytest.mark.parametrize(
    "command,args",
    [
        (install_plugin, ["-f", "--no-check-pysigma", "splunk"]),
        (upgrade_plugin, ["--no-check-pysigma"]),
        (upgrade_plugin, ["--no-compatibility-check", "--no-check-pysigma"]),
        (uninstall_plugin, ["splunk"]),
    ],
)
def test_plugin_pip_ignores_modules_in_cwd(plugin_directory, planted_pip, command, args):
    cli = CliRunner()
    result = cli.invoke(command, args)
    assert result.exit_code == 0
    assert "Successfully" in result.output
    assert not planted_pip.exists()
    assert "PYTHONSAFEPATH" not in os.environ


class FakePlugin:
    def __init__(self, compatible, installed):
        self.compatible = compatible
        self.installed = installed

    def is_compatible(self):
        return self.compatible

    def install(self):
        self.installed.append(self)


def _stub_plugins(monkeypatch, compatibility):
    installed = []
    plugins = {
        identifier: FakePlugin(compatible, installed)
        for identifier, compatible in compatibility.items()
    }
    monkeypatch.setattr(
        sigma.cli.plugin, "get_plugin", lambda uuid, identifier: plugins[identifier]
    )
    monkeypatch.setattr(sigma.cli.plugin, "check_pysigma_command", lambda: None)
    return plugins, installed


def test_plugin_install_incompatible_installs_nothing(monkeypatch):
    plugins, installed = _stub_plugins(monkeypatch, {"a": True, "b": False})
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["a", "b"])
    assert result.exit_code != 0
    assert installed == []
    assert "'b'" in result.output


def test_plugin_install_unknown_compatibility(monkeypatch):
    plugins, installed = _stub_plugins(monkeypatch, {"a": True, "b": None, "c": False})
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["a", "b", "c"])
    assert result.exit_code != 0
    assert installed == []
    assert "not compatible with installed pySigma version: 'c'" in result.output
    assert "can't be determined: 'b'" in result.output

    result = cli.invoke(install_plugin, ["-f", "b"])
    assert result.exit_code == 0
    assert installed == [plugins["b"]]


def test_plugin_install_multiple_compatible(monkeypatch):
    plugins, installed = _stub_plugins(monkeypatch, {"a": True, "b": True})
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["a", "b"])
    assert result.exit_code == 0
    assert installed == [plugins["a"], plugins["b"]]


def test_plugin_install_force_incompatible(monkeypatch):
    plugins, installed = _stub_plugins(monkeypatch, {"a": True, "b": False})
    cli = CliRunner()
    result = cli.invoke(install_plugin, ["-f", "a", "b"])
    assert result.exit_code == 0
    assert installed == [plugins["a"], plugins["b"]]


@pytest.fixture
def stubbed_plugin(monkeypatch):
    """
    An installed plugin with two releases on (stubbed) PyPI: 1.0.0 is compatible with the installed
    pySigma major version, 2.0.0 requires the next one. pip calls and the pySigma check are recorded.
    """
    major = Version(importlib.metadata.version("pysigma")).major
    requirements = {
        "1.0.0": [f"pysigma (>={major}.0.0,<{major + 1}.0.0)"],
        "2.0.0": [f"pysigma (>={major + 1}.0.0,<{major + 2}.0.0)"],
    }

    def fake_pypi_json(package, version=None):
        if version is None:
            return {"releases": {v: [{"file": 1}] for v in requirements}}
        return {"info": {"requires_dist": requirements[version]}}

    plugin = SigmaPlugin.from_dict(
        {
            "uuid": "00000000-0000-4000-8000-000000000001",
            "type": "backend",
            "id": "demo",
            "description": "demo",
            "package": "pysigma-backend-demo",
            "project-url": "https://example.invalid",
            "report-issue-url": "https://example.invalid",
            "state": "stable",
            "pysigma-version": ">=0.1",
        }
    )
    directory = SigmaPluginDirectory()
    directory.register_plugin(plugin)

    calls = {"pip": [], "check_pysigma": 0}

    def fake_check_call(cmd, *args, **kwargs):
        calls["pip"].append(cmd[cmd.index("install") + 1 :])

    def fake_check_pysigma():
        calls["check_pysigma"] += 1

    monkeypatch.setattr(sigma.plugins.SigmaPlugin, "_get_pypi_json", staticmethod(fake_pypi_json))
    monkeypatch.setattr(sigma.plugins.SigmaPlugin, "is_installed", lambda self: True)
    monkeypatch.setattr(sigma.plugins.subprocess, "check_call", fake_check_call)
    monkeypatch.setattr(
        sigma.cli.plugin.SigmaPluginDirectory, "default_plugin_directory", lambda *a, **k: directory
    )
    monkeypatch.setattr(sigma.cli.plugin, "check_pysigma_command", fake_check_pysigma)
    return calls


def test_plugin_upgrade_installs_compatible_release(stubbed_plugin):
    cli = CliRunner()
    result = cli.invoke(upgrade_plugin, [])
    assert result.exit_code == 0
    assert "Successfully upgraded plugin 'demo'" in result.output
    assert stubbed_plugin["pip"][-1][-1] == "pysigma-backend-demo==1.0.0"
    assert stubbed_plugin["check_pysigma"] == 1


def test_plugin_upgrade_unknown_compatibility(stubbed_plugin, monkeypatch):
    monkeypatch.setattr(SigmaPlugin, "is_compatible", lambda self: None)
    result = CliRunner().invoke(upgrade_plugin, [])
    assert result.exit_code == 0
    assert "can't be determined" in result.output
    assert "Successfully" not in result.output
    assert stubbed_plugin["pip"] == []


def test_plugin_upgrade_without_compatibility_check(stubbed_plugin):
    cli = CliRunner()
    result = cli.invoke(upgrade_plugin, ["--no-compatibility-check", "--no-check-pysigma"])
    assert result.exit_code == 0
    assert "--upgrade" in stubbed_plugin["pip"][-1]
    assert stubbed_plugin["pip"][-1][-1] == "pysigma-backend-demo"
    assert stubbed_plugin["check_pysigma"] == 0


MALICIOUS = "Evil \x1b]0;PWNED\x07 \x1b[31mred\x9b31m bell\x07 end ü 日本語"


@pytest.fixture
def malicious_plugin_directory(monkeypatch):
    entry = _plugin_entry("evil\x1b]0;PWNED\x07id", "backend", "stable", MALICIOUS)
    entry["package"] = "pysigma-evil\x1b[31m"
    entry["project-url"] = "https://example.com/\x1b]0;PWNED\x07"
    entry["report-issue-url"] = "https://example.com/\x9b31m\x07"
    directory = SigmaPluginDirectory.from_dict({"plugins": {SPLUNK_UUID: entry}})
    monkeypatch.setattr(SigmaPluginDirectory, "default_plugin_directory", lambda: directory)
    monkeypatch.setattr(SigmaPlugin, "find_compatible_version", lambda self: "1.2.3")
    return directory


def assert_no_control_chars(output):
    for char in ("\x1b", "\x07", "\x9b", "\x9d"):
        assert char not in output
    assert "\\x1b]0;PWNED\\x07" in output


def test_plugin_list_escapes_directory_data(malicious_plugin_directory):
    result = CliRunner().invoke(list_plugins)
    assert result.exit_code == 0, result.output
    assert_no_control_chars(result.output)
    assert "\\x9b31m" in result.output
    assert "ü 日本語" in result.output


def test_plugin_show_escapes_directory_data(malicious_plugin_directory):
    result = CliRunner().invoke(plugin_group, ["show", "-u", SPLUNK_UUID])
    assert result.exit_code == 0, result.output
    assert_no_control_chars(result.output)
    for escaped in ("\\x1b[31m", "\\x9b31m", "pysigma-evil"):
        assert escaped in result.output
    assert "ü 日本語" in result.output


def test_plugin_not_found_error_escapes_identifier(plugin_directory):
    result = CliRunner().invoke(plugin_group, ["show", "nope\x1b]0;PWNED\x07"])
    assert result.exit_code != 0
    assert_no_control_chars(result.output)
