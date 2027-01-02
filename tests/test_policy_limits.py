import pytest
import sigma.policy as _sigma_policy_module
from click.testing import CliRunner
from sigma.policy import default_policy as _original_default_policy

from sigma.cli.check import check
from sigma.cli.convert import convert
from sigma.cli.match import match
from sigma.cli.pysigma import POLICY_LIMIT_OPTIONS, build_sigma_policy


@pytest.fixture(autouse=True)
def restore_default_policy():
    yield
    _sigma_policy_module.default_policy = _original_default_policy


def test_limit_options_match_pysigma_limit_fields():
    assert set(POLICY_LIMIT_OPTIONS) == set(_sigma_policy_module.SigmaPolicy.limit_fields)


def test_build_policy_without_limits_keeps_defaults():
    policy = build_sigma_policy(None, None, False, (), False)
    for name in POLICY_LIMIT_OPTIONS:
        assert getattr(policy, name) == getattr(_original_default_policy, name)


def test_build_policy_limit_values():
    policy = build_sigma_policy(
        "safe", None, False, (), False, {"max_rule_elements": 5, "max_query_size": "none", "max_output_size": None}
    )
    assert policy.max_rule_elements == 5
    assert policy.max_query_size is None
    assert policy.max_output_size == _original_default_policy.max_output_size


def test_build_policy_unknown_limit():
    with pytest.raises(ValueError):
        build_sigma_policy(None, None, False, (), False, {"max_bogus": 1})


@pytest.mark.parametrize("name", POLICY_LIMIT_OPTIONS)
def test_check_limit_option(name):
    option = "--" + name.replace("_", "-")
    result = CliRunner().invoke(check, [option, "123", "tests/files/valid"])
    assert result.exit_code == 0
    assert getattr(_sigma_policy_module.default_policy, name) == 123


def test_check_limit_none_disables_limit():
    result = CliRunner().invoke(check, ["--max-query-size", "none", "tests/files/valid"])
    assert result.exit_code == 0
    assert _sigma_policy_module.default_policy.max_query_size is None


@pytest.mark.parametrize("value", ["0", "-1", "abc", "1.5"])
def test_invalid_limit_value(value):
    result = CliRunner().invoke(check, ["--max-rule-elements", value, "tests/files/valid"])
    assert result.exit_code == 2
    assert "positive integer or 'none'" in result.output


@pytest.mark.parametrize("command", [check, convert, match])
def test_commands_offer_limit_options(command):
    result = CliRunner().invoke(command, ["--help"])
    assert result.exit_code == 0
    for name in POLICY_LIMIT_OPTIONS:
        assert "--" + name.replace("_", "-") in result.output


def requires_limit(name):
    return pytest.mark.skipif(
        name not in _sigma_policy_module.SigmaPolicy.limit_fields,
        reason=f"Installed pySigma version has no policy limit {name}",
    )


RULE = """
title: Test
status: test
logsource:
    category: test
detection:
    selection:
        field{modifier}: {value}
    condition: {condition}
"""


@pytest.mark.parametrize(
    "option, value, rule",
    [
        pytest.param(
            "--max-yaml-depth",
            "2",
            RULE.format(modifier="", value="value", condition="selection"),
            marks=requires_limit("max_yaml_depth"),
        ),
        pytest.param(
            "--max-condition-depth",
            "1",
            RULE.format(modifier="", value="value", condition="not (selection and not selection)"),
            marks=requires_limit("max_condition_depth"),
        ),
        pytest.param(
            "--max-windash-dashes",
            "1",
            RULE.format(modifier="|windash", value="'-a -b'", condition="selection"),
            marks=requires_limit("max_windash_dashes"),
        ),
    ],
)
def test_limit_option_is_enforced(tmp_path, option, value, rule):
    (tmp_path / "rule.yml").write_text(rule)
    args = ["-t", "text_query_test", "--without-pipeline", str(tmp_path)]
    assert CliRunner().invoke(convert, args).exit_code == 0
    assert CliRunner().invoke(convert, [option, value] + args).exit_code != 0


@requires_limit("max_yaml_depth")
def test_check_limit_option_applies_to_validation_config():
    args = ["-c", "tests/files/validation_config.yml", "tests/files/valid"]
    assert CliRunner().invoke(check, args).exit_code == 0
    result = CliRunner().invoke(check, ["--max-yaml-depth", "1"] + args)
    assert result.exit_code == 1
    assert "Failed to load validation configuration" in result.output


def test_convert_limit_option():
    result = CliRunner().invoke(
        convert,
        ["--max-condition-nodes", "77", "-t", "text_query_test", "-p", "another_test", "--disable-pipeline-check", "tests/files/valid"],
    )
    assert result.exit_code == 0
    assert _sigma_policy_module.default_policy.max_condition_nodes == 77
