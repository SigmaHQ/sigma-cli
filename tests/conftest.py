import subprocess
import tempfile
from pathlib import Path

import pytest
from sigma.data import mitre_attack, mitre_d3fend

MITRE_FILES = Path(__file__).parent / "files" / "mitre"


def pytest_addoption(parser):
    parser.addoption(
        "--run-integration",
        action="store_true",
        help="Run integration tests that access online services.",
    )


def pytest_collection_modifyitems(config, items):
    """Skip integration tests unless they were requested with --run-integration."""
    if config.getoption("--run-integration"):
        return
    skip = pytest.mark.skip(reason="integration test, run with --run-integration")
    for item in items:
        if item.get_closest_marker("integration"):
            item.add_marker(skip)


def pytest_configure(config):
    """Register the integration marker and let pySigma load MITRE data from local files
    instead of downloading it.

    The latter must happen before test modules are imported, because some backends load the
    data on import. A temporary cache directory keeps the user's cache untouched.
    """
    config.addinivalue_line("markers", "integration: test that accesses online services")
    cache_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    config.add_cleanup(cache_dir.cleanup)
    for module, name in ((mitre_attack, "attack"), (mitre_d3fend, "d3fend")):
        # The order matters: set_url() clears the cache that is currently configured.
        module.set_cache_dir(str(Path(cache_dir.name) / name))
        config.add_cleanup(module._get_cache().close)
        module.set_url(str(MITRE_FILES / f"{name}.json"))


@pytest.fixture
def planted_pip(monkeypatch, tmp_path):
    """Run sigma from a directory that contains a pip.py and replace the pip command line of
    pip child processes with a harmless ``pip --version``, keeping the interpreter, its options
    and its environment. Returns the file that the planted pip.py creates when it is imported
    instead of the installed pip.
    """
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.chdir(tmp_path)
    marker = tmp_path / "planted_pip_imported"
    (tmp_path / "pip.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    run = subprocess.run

    def run_pip_version(args, *posargs, **kwargs):
        module = args.index("-m")
        run(args[: module + 2] + ["--version"], capture_output=True)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", run_pip_version)
    monkeypatch.setattr(subprocess, "check_call", run_pip_version)
    return marker
