import tempfile
from pathlib import Path

from sigma.data import mitre_attack, mitre_d3fend

MITRE_FILES = Path(__file__).parent / "files" / "mitre"


def pytest_configure(config):
    """Let pySigma load MITRE data from local files instead of downloading it.

    This must happen before test modules are imported, because some backends load the data
    on import. A temporary cache directory keeps the user's cache untouched.
    """
    cache_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    config.add_cleanup(cache_dir.cleanup)
    for module, name in ((mitre_attack, "attack"), (mitre_d3fend, "d3fend")):
        # The order matters: set_url() clears the cache that is currently configured.
        module.set_cache_dir(str(Path(cache_dir.name) / name))
        config.add_cleanup(module._get_cache().close)
        module.set_url(str(MITRE_FILES / f"{name}.json"))
