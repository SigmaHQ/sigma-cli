import re
from types import SimpleNamespace

from click.testing import CliRunner

import sigma.cli.main
from sigma.cli.main import cli as main, version


def test_help():
    cli = CliRunner()
    result = cli.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 10


def test_version(monkeypatch):
    pypi_data = {"releases": {"1.0.0": [], "999.0.0": []}}
    monkeypatch.setattr(
        sigma.cli.main.requests,
        "get",
        lambda *args, **kwargs: SimpleNamespace(json=lambda: pypi_data),
    )
    cli = CliRunner()
    result = cli.invoke(version)
    assert result.exit_code == 0
    assert re.search("\\d+\\.\\d+\\.\\d+", result.stdout)
    assert "999.0.0" in result.stdout
