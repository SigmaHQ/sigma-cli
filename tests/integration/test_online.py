"""Integration tests against the real plugin directory, PyPI and pip.

They are skipped by default. Run only them with:

    poetry run pytest --run-integration -m integration

pip runs in a temporary virtual environment, so the current environment isn't modified.
"""

import os
import subprocess
import sys
import venv

import pytest
from click.testing import CliRunner
from packaging.version import Version
from sigma.plugins import SigmaPluginDirectory

from sigma.cli.main import version
from sigma.cli.plugin import (
    install_plugin,
    list_plugins,
    show_plugin,
    uninstall_plugin,
)

pytestmark = pytest.mark.integration

SPLUNK_UUID = "4af37b53-f1ec-4567-8017-2fb9315397a1"
SPLUNK_PACKAGE = "pysigma-backend-splunk"


def invoke(command, args=()):
    result = CliRunner().invoke(command, list(args))
    assert result.exit_code == 0, f"{result.output}\n{result.exception!r}"
    return result.output


def installed_version(python, package):
    """Version of a package installed for the given interpreter, None if not installed."""
    script = (
        "import importlib.metadata as m, sys\n"
        "try:\n"
        "    print(m.version(sys.argv[1]))\n"
        "except m.PackageNotFoundError:\n"
        "    pass\n"
    )
    output = subprocess.check_output([python, "-I", "-c", script, package], text=True)
    return Version(output.strip()) if output.strip() else None


@pytest.fixture
def isolated_python(tmp_path, monkeypatch):
    """Let pySigma run pip in a temporary virtual environment instead of the current one."""
    venv_dir = tmp_path / "venv"
    venv.create(venv_dir, with_pip=True)
    python = str(
        venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    )
    monkeypatch.setattr(sys, "executable", python)
    return python


def test_plugin_directory():
    directory = SigmaPluginDirectory.default_plugin_directory()
    splunk = directory.get_plugin_by_uuid(SPLUNK_UUID)
    assert splunk.id == "splunk"
    assert splunk.package.lower() == SPLUNK_PACKAGE


def test_plugin_list():
    # The search term limits the number of PyPI compatibility lookups.
    output = invoke(list_plugins, ["-t", "backend", "splunk"])
    assert any("splunk" in line and "yes" in line for line in output.splitlines())


def test_plugin_show():
    output = invoke(show_plugin, ["-u", SPLUNK_UUID])
    assert any(
        "Compatible?" in line and "True" in line for line in output.splitlines()
    )


def test_version():
    # The online version is silently omitted if PyPI can't be queried.
    assert "online pypi.org" in invoke(version)


def test_plugin_install_and_uninstall(isolated_python):
    splunk = SigmaPluginDirectory.default_plugin_directory().get_plugin_by_id("splunk")
    compatible_version = splunk.find_compatible_version()
    assert compatible_version is not None
    assert installed_version(isolated_python, SPLUNK_PACKAGE) is None

    # The pySigma check would inspect the current environment, not the temporary one.
    invoke(install_plugin, ["--no-check-pysigma", "splunk"])
    assert installed_version(isolated_python, SPLUNK_PACKAGE) == Version(
        compatible_version
    )

    invoke(uninstall_plugin, ["splunk"])
    assert installed_version(isolated_python, SPLUNK_PACKAGE) is None
