import sys
from urllib.error import HTTPError

import pytest

from sigma.analyze.attack_svg import (
    AttackSvgError,
    get_attack_stix_path,
    navigator_color,
    render_attack_svg,
)

GRADIENT = ["#66b1ffff", "#ff66f4ff"]


def test_navigator_color_bounds():
    assert navigator_color(0, 0, 20, GRADIENT) == "#66b1ff"
    assert navigator_color(20, 0, 20, GRADIENT) == "#ff66f4"
    assert navigator_color(-5, 0, 20, GRADIENT) == "#66b1ff"
    assert navigator_color(25, 0, 20, GRADIENT) == "#ff66f4"


def test_navigator_color_matches_navigator():
    assert navigator_color(2, 0, 20, GRADIENT) == "#75a9fe"
    assert navigator_color(3, 0, 20, GRADIENT) == "#7da6fd"
    assert navigator_color(6, 0, 20, GRADIENT) == "#949afc"


def test_navigator_color_equal_bounds():
    assert navigator_color(0, 0, 0, GRADIENT) == "#ff66f4"


def test_navigator_color_shorthand_hex():
    assert navigator_color(0, 0, 10, ["#fff", "#000"]) == "#ffffff"
    assert navigator_color(10, 0, 10, ["#fff", "#000"]) == "#000000"


def test_navigator_color_invalid_color():
    with pytest.raises(AttackSvgError):
        navigator_color(1, 0, 10, ["red"])


def test_get_attack_stix_path_prefers_version(tmp_path, monkeypatch):
    calls = []

    def fake_download(url, path):
        calls.append(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")

    monkeypatch.setattr("sigma.analyze.attack_svg._download", fake_download)

    path = get_attack_stix_path("19.1", cache_dir=tmp_path, on_download=calls.append)

    assert path == tmp_path / "enterprise-attack-19.1.json"
    assert path.read_text() == "{}"
    assert calls[-1].endswith("enterprise-attack-19.1.json")

    calls.clear()
    assert get_attack_stix_path("19.1", cache_dir=tmp_path) == path
    assert calls == []


def test_get_attack_stix_path_falls_back_to_latest(tmp_path, monkeypatch):
    calls = []

    def fake_download(url, path):
        calls.append(url)
        if "enterprise-attack-0.0.json" in url:
            raise HTTPError(url, 404, "Not Found", None, None)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")

    monkeypatch.setattr("sigma.analyze.attack_svg._download", fake_download)

    path = get_attack_stix_path("0.0", cache_dir=tmp_path)

    assert path == tmp_path / "enterprise-attack.json"
    assert len(calls) == 2


def test_render_attack_svg_requires_optional_dependency(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "mitreattack", None)

    with pytest.raises(AttackSvgError, match="mitreattack-python"):
        render_attack_svg({}, tmp_path / "heatmap.svg")


def test_render_attack_svg_missing_attack_data(tmp_path):
    pytest.importorskip("mitreattack.navlayers.exporters.to_svg")

    with pytest.raises(AttackSvgError, match="not found"):
        render_attack_svg(
            {}, tmp_path / "heatmap.svg", attack_data=tmp_path / "missing.json"
        )


def test_deterministic_text_wrapping():
    svg_objects = pytest.importorskip("mitreattack.navlayers.exporters.svg_objects")

    from sigma.analyze.attack_svg import _install_deterministic_text_wrapping

    _install_deterministic_text_wrapping()

    breaks = svg_objects._find_breaks(3, 1)
    assert isinstance(breaks, list)
    assert breaks == sorted(breaks)
