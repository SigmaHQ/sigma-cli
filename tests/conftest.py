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
