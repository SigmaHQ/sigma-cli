import json
import pathlib

from click.testing import CliRunner
import pytest
from sigma.cli.convert import convert
from sigma.policy.regex_engine import PythonRegexEngine, RE2RegexEngine
import sigma.policy as _sigma_policy_module
import sigma.backends.test.backend


def test_convert_help():
    cli = CliRunner()
    result = cli.invoke(convert, ["--help"])
    assert result.exit_code == 0
    assert len(result.stdout.split()) > 20


def test_convert_output_list_of_str():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "tests/files/valid",
        ],
    )
    assert (
        'EventID=1 and ParentImage endswith "\\httpd.exe" and Image endswith "\\cmd.exe"'
        in result.stdout
    )

def test_convert_invalid_rule():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "tests/files/sigma_rule_without_condition.yml",
        ],
    )
    assert result.exit_code > 0
    assert "at least one condition" in result.stderr


def test_convert_yaml_syntax_error(tmp_path):
    (tmp_path / "broken.yml").write_text("title: [unclosed\n")
    cli = CliRunner()
    result = cli.invoke(convert, ["-t", "text_query_test", str(tmp_path)])
    assert result.exit_code == 1
    assert "Error while converting: YAML syntax error" in result.stderr
    assert "broken.yml" in result.stderr


def test_convert_stdin():
    cli = CliRunner()
    with open("tests/files/valid/sigma_rule.yml", "rt") as yml_file:
        input = yml_file.read()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "-",
        ],
        input=input,
    )
    assert (
        'EventID=1 and ParentImage endswith "\\httpd.exe" and Image endswith "\\cmd.exe"'
        in result.stdout
    )


def test_convert_output_list_of_dict():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "list_of_dict", "tests/files/valid"]
    )
    assert "ParentImage" in result.stdout


def test_convert_output_list_of_dict_indent():
    cli = CliRunner()
    result_noindent = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "list_of_dict", "tests/files/valid"]
    )
    result_indent = cli.invoke(
        convert,
        ["-t", "text_query_test", "-f", "list_of_dict", "-j", "2", "tests/files/valid"],
    )
    assert len(result_indent.stdout.split("\n")) > len(
        result_noindent.stdout.split("\n")
    )


def test_convert_output_str():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "str", "-c", "test", "tests/files/valid"]
    )
    assert "ParentImage" in result.stdout


# The following test is hard to implement: in a terminal it behaves as expected, as test it seems to be
# something different. The outcome if this fails is also non-fatal: the user gets some binary output on a tty.
# Therefore, the test is not implemented for now.
""" def test_convert_output_bytes_without_output(monkeypatch):
    monkeypatch.setattr("click._io.IOBase", "isatty", lambda self: True)
    cli = CliRunner()
    result = cli.invoke(convert, ["-t", "qradar", "-f", "extension", "tests/files/valid"])
    assert "provide output file" in result.stdout """


def test_convert_output_bytes(tmp_path):
    cli = CliRunner()
    test_file = tmp_path / "test.bin"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-f",
            "bytes",
            "-o",
            str(test_file),
            "tests/files/valid",
        ],
    )
    assert result.exit_code == 0
    assert "ParentImage" in open(test_file, "r").read()


def test_convert_output_dict_to_file(tmp_path, monkeypatch):
    """A backend returning a dict must honour --output/-o like all other result types."""
    monkeypatch.setattr(
        sigma.backends.test.backend.TextQueryTestBackend,
        "convert",
        lambda self, rule_collection, output_format=None, correlation_method=None, callback=None: {
            "queries": ["ParentImage"]
        },
    )
    cli = CliRunner()
    test_file = tmp_path / "test.json"
    result = cli.invoke(
        convert,
        ["-t", "text_query_test", "-o", str(test_file), "tests/files/valid"],
    )
    assert result.exit_code == 0
    assert "queries" not in result.stdout
    assert json.loads(test_file.read_text()) == {"queries": ["ParentImage"]}


def test_convert_unknown_backend():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "notexisting", "-f", "foo", "tests/files/valid"]
    )
    assert "Invalid value for" in result.stderr
    assert "--plugin-type backend" in result.stderr


def test_convert_unknown_format():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "nonexisting", "tests/files/valid"]
    )
    assert "Invalid value for format" in result.stderr
    assert "sigma list formats" in result.stderr


def test_convert_unknown_pipeline():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-p", "nonexisting", "tests/files/valid"]
    )
    assert "'nonexisting' was not found" in result.stderr
    assert "--plugin-type pipeline" in result.stderr


def test_convert_missing_input():
    cli = CliRunner()
    result = cli.invoke(convert, ["-t", "text_query_test"])
    assert "Missing argument" in result.stderr


def test_convert_missing_pipeline():
    cli = CliRunner()
    result = cli.invoke(convert, ["-t", "mandatory_pipeline_test", "tests/files/valid"])
    assert result.exit_code > 0 and "pipeline required" in result.stderr


def test_convert_missing_pipeline_ignore():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["-t", "mandatory_pipeline_test", "--without-pipeline", "tests/files/valid"],
    )
    assert "ParentImage" in result.stdout


def test_convert_wrong_pipeline():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-p", "another_test", "tests/files/valid"]
    )
    assert result.exit_code > 0 and "'another_test' is not intended" in result.stderr


def test_yml_pipeline_doesnt_trigger_wrong_pipeline():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "dummy_test",
            "-p",
            "tests/files/custom_pipeline.yml",
            "tests/files/valid",
        ],
    )
    assert "some_other_string" in result.stdout


def test_backend_option_invalid_format():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-O", "invalid", "tests/files/valid"]
    )
    assert result.exit_code != 0
    assert "not format key=value" in result.stderr


def test_backend_option_invalid_type():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-O", 123, "tests/files/valid"]
    )
    assert result.exit_code != 0
    assert "must be a string" in result.stderr


def test_convert_output_backend_option():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-f",
            "list_of_dict",
            "-O",
            "testparam=testvalue",
            "tests/files/valid",
        ],
    )
    assert "testvalue" in result.stdout


def test_convert_output_backend_option_list():
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-f",
            "list_of_dict",
            "-O",
            "testparam=123",
            "-O",
            "testparam=test",
            "tests/files/valid",
        ],
    )
    assert '[123, "test"]' in result.stdout


def test_convert_correlation_method_without_backend_correlation_support(monkeypatch):
    monkeypatch.setattr(sigma.backends.test.backend.TextQueryTestBackend, "correlation_methods", None)
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "str", "-c", "test", "tests/files/valid"]
    )
    assert result.exit_code != 0
    assert "Backend 'text_query_test' does not support correlation" in result.stderr


def test_convert_invalid_correlation_method():
    cli = CliRunner()
    result = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "str", "-c", "invalid", "tests/files/valid"]
    )
    assert result.exit_code != 0
    assert "Correlation method 'invalid' is not supported" in result.stderr


def test_convert_output_dir_basic(tmp_path):
    """Test basic output to separate files in a directory."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "--output-dir",
            str(output_dir),
            "tests/files/multiple_rules/rule_1.yml",
            "tests/files/multiple_rules/rule_2.yml",
        ],
    )
    assert result.exit_code == 0
    assert "Wrote 2 file(s)" in result.stderr
    
    # Check that output files exist
    assert (output_dir / "rule_1.txt").exists()
    assert (output_dir / "rule_2.txt").exists()
    
    # Check content
    content1 = (output_dir / "rule_1.txt").read_text()
    assert 'Image endswith "\\test1.exe"' in content1


def test_convert_output_dir_with_subdirs(tmp_path):
    """Test output with directory structure preserved."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "--output-dir",
            str(output_dir),
            "--output-filename-template",
            "{path}/{stem}.esql",
            "tests/files/multiple_rules/",
        ],
    )
    assert result.exit_code == 0
    
    # Check that output files exist with subdirectories
    assert (output_dir / "windows" / "windows_rule.esql").exists()
    assert (output_dir / "linux" / "linux_rule.esql").exists()


def test_convert_output_dir_flat(tmp_path):
    """Test output with flat structure (no subdirs)."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "--output-dir",
            str(output_dir),
            "--output-filename-template",
            "{stem}.txt",
            "tests/files/multiple_rules/",
        ],
    )
    assert result.exit_code == 0
    
    # Check that all files are in the root output directory
    assert (output_dir / "rule_1.txt").exists()
    assert (output_dir / "rule_2.txt").exists()
    assert (output_dir / "windows_rule.txt").exists()
    assert (output_dir / "linux_rule.txt").exists()


def test_convert_output_dir_mutually_exclusive(tmp_path):
    """Test that --output and --output-dir are mutually exclusive."""
    cli = CliRunner()
    output_file = tmp_path / "output.txt"
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "--output",
            str(output_file),
            "--output-dir",
            str(output_dir),
            "tests/files/valid",
        ],
    )
    assert result.exit_code != 0
    assert "mutually exclusive" in result.stderr


def test_convert_output_dir_with_index(tmp_path):
    """Test output with index for rules that generate multiple queries."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            "another_test",
            "--disable-pipeline-check",
            "--output-dir",
            str(output_dir),
            "--output-filename-template",
            "{stem}-{index}.txt",
            "tests/files/multiple_rules/multi_condition.yml",
        ],
    )
    assert result.exit_code == 0
    
    # Check that output files with indexes exist
    # The rule has 3 conditions, so it should generate 3 separate queries
    assert (output_dir / "multi_condition-1.txt").exists()
    assert (output_dir / "multi_condition-2.txt").exists()
    assert (output_dir / "multi_condition-3.txt").exists()


def test_convert_output_dir_with_correlation_rules(tmp_path):
    """Test that correlation rules are supported with --output-dir."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-c",
            "test",
            "--output-dir",
            str(output_dir),
            "tests/files/sigma_correlation_rules.yml",
        ],
    )
    # Should succeed with correlation rules now
    assert result.exit_code == 0
    
    # Verify that output files were created
    assert output_dir.exists()
    output_files = list(output_dir.glob("*.txt"))
    # Files are written for the output rules (the correlation rules and base rules with
    # generate: true), the same rules that are converted without --output-dir
    assert len(output_files) > 0, f"Expected output files in {output_dir}, but found none"


def test_convert_output_dir_with_filter(tmp_path):
    """Test that filters are applied correctly with --output-dir."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "--filter",
            "tests/files/sigma_filter.yml",
            "--output-dir",
            str(output_dir),
            "tests/files/valid/sigma_rule.yml",
        ],
    )
    assert result.exit_code == 0

    # Check that output file exists
    assert (output_dir / "sigma_rule.txt").exists()
    
    # Check that filter was applied
    content = (output_dir / "sigma_rule.txt").read_text()
    assert 'not User startswith "ADM_"' in content


def test_convert_output_dir_applies_output_format(tmp_path):
    """--output-dir must write the query as finalized for the chosen output format."""
    cli = CliRunner()
    single = cli.invoke(
        convert, ["-t", "text_query_test", "-f", "test", "tests/files/valid/sigma_rule.yml"]
    )
    assert single.exit_code == 0
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-f",
            "test",
            "--output-dir",
            str(output_dir),
            "tests/files/valid/sigma_rule.yml",
        ],
    )
    assert result.exit_code == 0
    content = (output_dir / "sigma_rule.txt").read_text()
    assert content.startswith("[ ") and content.endswith(" ]")
    assert content == single.stdout.strip()


def test_convert_output_dir_applies_pipeline_postprocessing(tmp_path):
    """--output-dir must apply query postprocessing items of processing pipelines."""
    pipeline = tmp_path / "embed.yml"
    pipeline.write_text(
        "name: embed\n"
        "priority: 100\n"
        "postprocessing:\n"
        "  - type: embed\n"
        "    prefix: 'index=prod ('\n"
        "    suffix: ')'\n"
    )
    output_dir = tmp_path / "output"
    cli = CliRunner()
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-p",
            str(pipeline),
            "--output-dir",
            str(output_dir),
            "tests/files/valid/sigma_rule.yml",
        ],
    )
    assert result.exit_code == 0
    content = (output_dir / "sigma_rule.txt").read_text()
    assert content.startswith("index=prod (") and content.endswith(")")


def test_convert_output_dir_skips_non_output_correlation_base_rules(tmp_path):
    """Base rules that are not output (generate: false) must not be written with --output-dir."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "-c",
            "test",
            "--output-dir",
            str(output_dir),
            "tests/files/sigma_correlation_rules.yml",
        ],
    )
    assert result.exit_code == 0
    # The file holds three correlation rules and three base rules; only the three
    # correlation rules are output (the same three queries that -o prints). The
    # template has no {index}, so they share one output file.
    assert "Wrote 1 file(s)" in result.stderr
    stdout_result = cli.invoke(
        convert,
        ["-t", "text_query_test", "-c", "test", "tests/files/sigma_correlation_rules.yml"],
    )
    content = (output_dir / "sigma_correlation_rules.txt").read_text()
    assert content.strip() == stdout_result.stdout.strip()


def _rule_yaml(title, value, rule_id=None):
    id_line = f"id: {rule_id}\n" if rule_id else ""
    return (
        f"title: {title}\n{id_line}logsource:\n  category: test\n"
        f"detection:\n  sel:\n    fieldA: {value}\n  condition: sel\n"
    )


def test_convert_output_dir_multiple_queries_without_index(tmp_path):
    """All queries of a multi-condition rule end up in its file if the template has no {index}."""
    cli = CliRunner()
    output_dir = tmp_path / "output"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "--output-dir",
            str(output_dir),
            "tests/files/multiple_rules/multi_condition.yml",
        ],
    )
    assert result.exit_code == 0
    assert "Wrote 1 file(s)" in result.stderr
    content = (output_dir / "multi_condition.txt").read_text()
    for exe in ("first", "second", "third"):
        assert f"\\{exe}.exe" in content


def test_convert_output_dir_same_stem_different_sources(tmp_path):
    """Rules from different source files mapping to the same output file are not overwritten."""
    input_dir = tmp_path / "rules"
    (input_dir / "a").mkdir(parents=True)
    (input_dir / "b").mkdir()
    (input_dir / "a" / "proc.yml").write_text(
        _rule_yaml("Proc A", "value_a", "11111111-0000-4000-8000-000000000001")
    )
    (input_dir / "b" / "proc.yml").write_text(
        _rule_yaml("Proc B", "value_b", "11111111-0000-4000-8000-000000000002")
    )
    output_dir = tmp_path / "output"
    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["-t", "text_query_test", "--output-dir", str(output_dir), str(input_dir)],
    )
    assert result.exit_code == 1
    assert "Wrote 1 file(s)" in result.stderr
    assert "1 result(s) not written" in result.stderr
    assert [p.name for p in output_dir.iterdir()] == ["proc.txt"]
    content = (output_dir / "proc.txt").read_text()
    assert ("value_a" in content) != ("value_b" in content)

    # With {path} in the template both are written.
    output_dir = tmp_path / "output_path"
    result = cli.invoke(
        convert,
        [
            "-t",
            "text_query_test",
            "--output-dir",
            str(output_dir),
            "--output-filename-template",
            "{path}/{stem}.txt",
            str(input_dir),
        ],
    )
    assert result.exit_code == 0
    assert "Wrote 2 file(s)" in result.stderr
    assert "value_a" in (output_dir / "a" / "proc.txt").read_text()
    assert "value_b" in (output_dir / "b" / "proc.txt").read_text()


def test_convert_output_dir_rules_without_id_same_title(tmp_path):
    """Rules without id sharing a title are distinct rules and written to their own files."""
    input_dir = tmp_path / "rules"
    input_dir.mkdir()
    (input_dir / "one.yml").write_text(_rule_yaml("Same title", "value_one"))
    (input_dir / "two.yml").write_text(_rule_yaml("Same title", "value_two"))
    output_dir = tmp_path / "output"
    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["-t", "text_query_test", "--output-dir", str(output_dir), str(input_dir)],
    )
    assert result.exit_code == 0
    assert "Wrote 2 file(s)" in result.stderr
    one = (output_dir / "one.txt").read_text()
    two = (output_dir / "two.txt").read_text()
    assert "value_one" in one and "value_two" not in one
    assert "value_two" in two and "value_one" not in two


UNCONVERTIBLE_RULE = """title: Unconvertible
id: 9f1b8f4a-0000-4000-8000-000000000001
logsource:
  category: test
detection:
  sel:
    fieldA|expand: "%var%"
  condition: sel
"""


def _write_rules_with_unconvertible(tmp_path):
    input_dir = tmp_path / "rules"
    input_dir.mkdir()
    (input_dir / "a_unconvertible.yml").write_text(UNCONVERTIBLE_RULE)
    (input_dir / "b_rule.yml").write_text(
        pathlib.Path("tests/files/valid/sigma_rule.yml").read_text()
    )
    return input_dir


def test_convert_output_dir_conversion_error_fails_and_continues(tmp_path):
    """A rule that fails to convert makes --output-dir exit non-zero, but later rules are still written."""
    input_dir = _write_rules_with_unconvertible(tmp_path)
    output_dir = tmp_path / "output"
    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["-t", "text_query_test", "--output-dir", str(output_dir), str(input_dir)],
    )
    assert result.exit_code == 1
    assert "a_unconvertible.yml" in result.stderr
    assert "1 rule(s) failed to convert" in result.stderr
    assert not (output_dir / "a_unconvertible.txt").exists()
    assert (output_dir / "b_rule.txt").exists()


def test_convert_output_dir_conversion_error_skip_unsupported(tmp_path):
    """With --skip-unsupported the failing rule is only reported as ignored error."""
    input_dir = _write_rules_with_unconvertible(tmp_path)
    output_dir = tmp_path / "output"
    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["-t", "text_query_test", "-s", "--output-dir", str(output_dir), str(input_dir)],
    )
    assert result.exit_code == 0
    assert "Ignored errors" in result.output
    assert (output_dir / "b_rule.txt").exists()


# ── Policy / SigmaPolicy option tests ──────────────────────────────────────

_BASE_CONVERT_ARGS = ["-t", "text_query_test", "-p", "another_test", "--disable-pipeline-check", "tests/files/valid"]


def test_convert_policy_default():
    """No --policy flag: SafePolicy (RE2 engine, template vars disabled) is the pySigma default."""
    cli = CliRunner()
    result = cli.invoke(convert, _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, RE2RegexEngine)
    assert not _sigma_policy_module.default_policy.allow_template_vars
    assert not _sigma_policy_module.default_policy.allow_external_sources


def test_convert_policy_safe():
    """--policy safe applies SafePolicy: RE2 engine, template vars and external sources disabled."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--policy", "safe"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, RE2RegexEngine)
    assert not _sigma_policy_module.default_policy.allow_template_vars
    assert not _sigma_policy_module.default_policy.allow_external_sources


def test_convert_policy_trusted():
    """--policy trusted applies TrustedPolicy: Python regex engine."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--policy", "trusted"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, PythonRegexEngine)


def test_convert_regex_engine_re2():
    """--regex-engine re2 sets RE2RegexEngine on the applied policy."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--regex-engine", "re2"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, RE2RegexEngine)


def test_convert_regex_engine_python():
    """--regex-engine python sets PythonRegexEngine on the applied policy."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--regex-engine", "python"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, PythonRegexEngine)


def test_convert_allow_external_sources():
    """--allow-external-sources sets allow_external_sources=True on the applied policy."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--allow-external-sources"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert _sigma_policy_module.default_policy.allow_external_sources


def test_convert_policy_with_template_vars():
    """--policy trusted --enable-template-vars: Python engine and allow_template_vars both set."""
    cli = CliRunner()
    result = cli.invoke(convert, ["--policy", "trusted", "--enable-template-vars"] + _BASE_CONVERT_ARGS)
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, PythonRegexEngine)
    assert _sigma_policy_module.default_policy.allow_template_vars


def test_convert_policy_safe_overridden_by_regex_engine(monkeypatch):
    """--policy safe --regex-engine python: Python engine overrides SafePolicy's RE2 on the pipeline."""
    captured = {}
    import sigma.cli.convert as conv_module
    real_resolve = conv_module.PolicyPipelineResolver.resolve

    def capturing_resolve(self, pipeline, target=None):
        pp = real_resolve(self, pipeline, target)
        captured["pipeline"] = pp
        return pp

    monkeypatch.setattr(conv_module.PolicyPipelineResolver, "resolve", capturing_resolve)

    cli = CliRunner()
    result = cli.invoke(
        convert,
        ["--policy", "safe", "--regex-engine", "python"] + _BASE_CONVERT_ARGS,
    )
    assert result.exit_code == 0
    assert isinstance(_sigma_policy_module.default_policy.regex_engine, PythonRegexEngine)
    assert isinstance(captured["pipeline"].policy.regex_engine, PythonRegexEngine)

