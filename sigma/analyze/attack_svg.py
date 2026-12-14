"""
Render MITRE ATT&CK Navigator layers as SVG.

The rendering is delegated to the optional ``mitreattack-python`` package. That exporter
needs the MITRE ATT&CK STIX bundle to build the matrix layout, so the bundle is downloaded
once and cached, unless the caller provides a local copy.

The colors are computed with the same algorithm as the ATT&CK Navigator instead of the
HCL interpolation used by ``mitreattack-python``, so an SVG generated here and an SVG
exported from the Navigator use the same colors for the same scores.
"""

from __future__ import annotations

import copy
import math
import os
import shutil
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ATTACK_STIX_BASE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack{suffix}.json"
)
SVG_INSTALL_HINT = (
    "Rendering ATT&CK heatmaps as SVG requires the optional 'mitreattack-python' package. "
    "Install it with 'pip install sigma-cli[svg]' or 'pipx inject sigma-cli mitreattack-python'."
)

# The Navigator turns the gradient into 100 colors and indexes that array with the score.
GRADIENT_STEPS = 100

# mitreattack-python iterates over a set while choosing line breaks, and the iteration
# order of strings depends on the interpreter hash seed. This flag records that the set
# was replaced by a sorted sequence, so the same layer always renders the same SVG.
_deterministic_text_wrapping_installed = False


def _install_deterministic_text_wrapping() -> None:
    """Make the line breaks chosen by ``mitreattack-python`` reproducible."""
    global _deterministic_text_wrapping_installed
    if _deterministic_text_wrapping_installed:
        return

    from mitreattack.navlayers.exporters import svg_objects

    original_find_breaks = getattr(svg_objects, "_find_breaks", None)
    if original_find_breaks is None:
        return

    def find_breaks(num_spaces: int, num_breaks: int = 3):
        return sorted(original_find_breaks(num_spaces, num_breaks))

    svg_objects._find_breaks = find_breaks
    _deterministic_text_wrapping_installed = True


class AttackSvgError(Exception):
    """Raised when an ATT&CK heatmap cannot be rendered as SVG."""


def default_stix_cache_dir() -> Path:
    """Return the directory in which the MITRE ATT&CK STIX bundle is cached."""
    cache_root = os.environ.get("XDG_CACHE_HOME")
    base = Path(cache_root) if cache_root else Path.home() / ".cache"
    return base / "sigma-cli" / "mitre_attack"


def _parse_color(color: str) -> tuple[int, int, int]:
    """Parse a ``#rgb``, ``#rgba``, ``#rrggbb`` or ``#rrggbbaa`` color, ignoring alpha."""
    value = color.lstrip("#")
    if len(value) in (3, 4):
        value = "".join(channel * 2 for channel in value)
    if len(value) not in (6, 8):
        raise AttackSvgError(f"Unsupported gradient color: {color!r}")
    try:
        return (
            int(value[0:2], 16),
            int(value[2:4], 16),
            int(value[4:6], 16),
        )
    except ValueError as e:
        raise AttackSvgError(f"Unsupported gradient color: {color!r}") from e


def _format_color(rgb: tuple[int, int, int]) -> str:
    return "#" + "".join(f"{channel:02x}" for channel in rgb)


def _round_half_up(value: float) -> int:
    """Round like JavaScript's ``Math.round``, which the Navigator relies on."""
    return math.floor(value + 0.5)


def navigator_color(
    score: float,
    min_value: float,
    max_value: float,
    colors: list[str],
) -> str:
    """
    Return the ``#rrggbb`` color the ATT&CK Navigator uses for a score.

    The Navigator samples its gradient at 100 positions and then interpolates in RGB space,
    with the score clamped between the minimum and maximum values.
    """
    if not colors:
        raise AttackSvgError("The layer gradient does not contain any colors.")
    stops = [_parse_color(color) for color in colors]

    if score >= max_value:
        return _format_color(stops[-1])
    if score <= min_value:
        return _format_color(stops[0])

    index = min(
        _round_half_up((score - min_value) / (max_value - min_value) * 100),
        GRADIENT_STEPS - 1,
    )
    position = index / (GRADIENT_STEPS - 1) * (len(stops) - 1)
    lower = int(position)
    if lower >= len(stops) - 1:
        return _format_color(stops[-1])

    blend = position - lower
    rgb = tuple(
        _round_half_up(start + (end - start) * blend)
        for start, end in zip(stops[lower], stops[lower + 1])
    )
    return _format_color(rgb)


class _NavigatorGradient:
    """Compute the colors of a layer gradient the way the ATT&CK Navigator does."""

    def __init__(self, colors: list[str], min_value: float, max_value: float):
        self.colors = colors
        self.min_value = min_value
        self.max_value = max_value

    def compute_color(self, score: float) -> str:
        return navigator_color(score, self.min_value, self.max_value, self.colors)


def _layer_for_rendering(
    layer: dict[str, Any],
) -> tuple[dict[str, Any], _NavigatorGradient | None]:
    """
    Return a copy of the layer that ``mitreattack-python`` accepts.

    The Navigator version and layer version are normalized to the versions supported by
    the exporter, and a gradient with equal bounds is widened, because the exporter cannot
    build such a gradient. The copy keeps the colors of the original gradient. Gradient
    colors that are not hexadecimal are left to the interpolation of ``mitreattack-python``.
    """
    render_layer = copy.deepcopy(layer)
    versions = render_layer.setdefault("versions", {})
    versions["layer"] = "4.5"
    versions["navigator"] = "5.0.0"

    gradient_data = layer.get("gradient") or {}
    colors = gradient_data.get("colors") or []
    min_value = gradient_data.get("minValue", 0)
    max_value = gradient_data.get("maxValue", 0)
    navigator_gradient = None
    if colors:
        try:
            for color in colors:
                _parse_color(color)
        except AttackSvgError:
            # Leave colors that are not hexadecimal to mitreattack-python.
            pass
        else:
            navigator_gradient = _NavigatorGradient(colors, min_value, max_value)

    render_gradient = render_layer.get("gradient")
    if (
        render_gradient is not None
        and render_gradient.get("minValue") is not None
        and render_gradient.get("maxValue") is not None
        and render_gradient["maxValue"] <= render_gradient["minValue"]
    ):
        render_gradient["maxValue"] = render_gradient["minValue"] + 1

    return render_layer, navigator_gradient


def _download(url: str, path: Path) -> None:
    """Download ``url`` to ``path`` atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".part")
    try:
        with urlopen(url, timeout=120) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def get_attack_stix_path(
    attack_version: str | None = None,
    *,
    cache_dir: str | Path | None = None,
    on_download: Callable[[str], None] | None = None,
) -> Path:
    """
    Return the path of a local MITRE ATT&CK STIX bundle, downloading it if necessary.

    A versioned bundle matching ``attack_version`` is preferred. If that version is not
    available, the current bundle is used.
    """
    cache = Path(cache_dir) if cache_dir is not None else default_stix_cache_dir()
    version = (
        str(attack_version)
        if attack_version and str(attack_version).lower() != "unknown"
        else None
    )

    if version is not None:
        versioned_path = cache / f"enterprise-attack-{version}.json"
        if versioned_path.is_file() and versioned_path.stat().st_size > 0:
            return versioned_path
        versioned_url = ATTACK_STIX_BASE_URL.format(suffix=f"-{version}")
        if on_download is not None:
            on_download(versioned_url)
        try:
            _download(versioned_url, versioned_path)
            return versioned_path
        except HTTPError as e:
            if e.code != 404:
                raise AttackSvgError(
                    f"Failed to download MITRE ATT&CK data from {versioned_url}: {e}"
                ) from e
        except (URLError, OSError) as e:
            raise AttackSvgError(
                f"Failed to download MITRE ATT&CK data from {versioned_url}: {e}"
            ) from e

    latest_path = cache / "enterprise-attack.json"
    if latest_path.is_file() and latest_path.stat().st_size > 0:
        return latest_path
    latest_url = ATTACK_STIX_BASE_URL.format(suffix="")
    if on_download is not None:
        on_download(latest_url)
    try:
        _download(latest_url, latest_path)
    except (HTTPError, URLError, OSError) as e:
        raise AttackSvgError(
            f"Failed to download MITRE ATT&CK data from {latest_url}: {e}. "
            "Download the bundle manually and pass it with --attack-data."
        ) from e
    return latest_path


def render_attack_svg(
    layer: dict[str, Any],
    svg_path: str | Path,
    *,
    attack_data: str | Path | None = None,
    width: float = 11,
    height: float = 8.5,
    unit: str = "in",
    on_download: Callable[[str], None] | None = None,
) -> Path:
    """
    Render a MITRE ATT&CK Navigator layer as an SVG file.

    :param layer: Navigator layer as a dictionary, as written by ``sigma analyze attack``.
    :param svg_path: Destination of the SVG file.
    :param attack_data: Optional local MITRE ATT&CK STIX bundle. Downloaded and cached when
        omitted.
    :param width: SVG width in ``unit``.
    :param height: SVG height in ``unit``.
    :param unit: Unit of ``width`` and ``height`` (``in``, ``cm``, ``px``, ``em`` or ``pt``).
    :param on_download: Called with the URL before the STIX bundle is downloaded.
    """
    try:
        from mitreattack.navlayers.core import Layer as NavigatorLayer
        from mitreattack.navlayers.exporters.to_svg import SVGConfig, ToSvg
    except ImportError as e:
        raise AttackSvgError(SVG_INSTALL_HINT) from e

    if attack_data is None:
        attack_version = (layer.get("versions") or {}).get("attack")
        stix_path = get_attack_stix_path(attack_version, on_download=on_download)
    else:
        stix_path = Path(attack_data)
        if not stix_path.is_file():
            raise AttackSvgError(f"MITRE ATT&CK data file not found: {stix_path}")

    render_layer, navigator_gradient = _layer_for_rendering(layer)
    try:
        _install_deterministic_text_wrapping()
        navigator_layer = NavigatorLayer(init_data=render_layer)
        if not hasattr(navigator_layer.layer, "gradient"):
            raise AttackSvgError(
                "The ATT&CK layer could not be loaded by mitreattack-python. "
                "Check that the layer contains a valid gradient."
            )
        gradient = navigator_layer.layer.gradient
        if gradient is not None and navigator_gradient is not None:
            gradient.compute_color = navigator_gradient.compute_color

        ToSvg(
            domain="enterprise",
            source="local",
            resource=str(stix_path),
            config=SVGConfig(width=width, height=height, unit=unit),
        ).to_svg(navigator_layer, str(svg_path))
    except AttackSvgError:
        raise
    except Exception as e:
        raise AttackSvgError(f"Failed to render the ATT&CK heatmap SVG: {e}") from e

    return Path(svg_path)
