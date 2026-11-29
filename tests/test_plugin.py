import subprocess
from uuid import uuid4

import pytest
from click.testing import CliRunner
from sigma.plugins import SigmaPlugin, SigmaPluginDirectory

import sigma.cli.plugin
from sigma.cli.plugin import (
    plugin_group,
    list_plugins,
    install_plugin,
    uninstall_plugin,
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
