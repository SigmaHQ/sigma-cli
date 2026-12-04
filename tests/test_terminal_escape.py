"""Rule-derived text must not reach the terminal with raw control or escape sequences."""

import os
import platform
import select
import pytest
from click.testing import CliRunner

from sigma.cli.analyze import analyze_group
from sigma.cli.check import check
from sigma.cli.convert import convert
from sigma.cli.rules import escape_control_chars

ESC = "\x1b"

RULE_TEMPLATE = """title: {title}
id: 5013332f-8a70-4e04-bcc1-06a98a2cca2e
status: test
level: {level}
logsource:
  category: test
detection:
  sel:
    {field}: x
  condition: sel
"""


def write_rule(path, title="Test rule", level="low", field="fieldA"):
    path.write_text(RULE_TEMPLATE.format(title=title, level=level, field=field))
    return path


def invoke_tty(command, args):
    # color=True keeps ANSI sequences like an interactive terminal does.
    return CliRunner().invoke(command, args, color=True)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("plain text", "plain text"),
        ("tab\tand\nnewline", "tab\tand\nnewline"),
        ("\x1b[2Jclear", "\\x1b[2Jclear"),
        ("osc\x1b]52;c;SGVsbG8=\x07", "osc\\x1b]52;c;SGVsbG8=\\x07"),
        ("carriage\rreturn", "carriage\\rreturn"),
        ("c1\x9bcsi\x7fdel", "c1\\x9bcsi\\x7fdel"),
        ("unicode ok: äöü", "unicode ok: äöü"),
    ],
)
def test_escape_control_chars(value, expected):
    assert escape_control_chars(value) == expected


def test_escape_control_chars_non_string():
    assert escape_control_chars(KeyError("a")) == "'a'"


def test_check_escapes_rule_level_in_error(tmp_path):
    rule = write_rule(tmp_path / "rule.yml", level='"\\e[2J\\e[Hlow"')
    result = invoke_tty(check, [str(rule)])
    assert "not a valid Sigma rule level" in result.output
    assert ESC not in result.output
    assert "\\x1b[2J" in result.output


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_check_escapes_rule_file_name(tmp_path):
    rule = write_rule(tmp_path / f"rule{ESC}[8m.yml", level="nope")
    result = invoke_tty(check, [str(rule)])
    assert "not a valid Sigma rule level" in result.output
    assert ESC not in result.output
    assert "rule\\x1b[8m.yml" in result.output


def test_convert_escapes_rule_errors(tmp_path):
    rule = write_rule(tmp_path / "rule.yml", level='"\\e]52;c;SGVsbG8=\\alow"')
    result = invoke_tty(convert, ["-t", "text_query_test", str(rule)])
    assert result.exit_code != 0
    assert "not a valid Sigma rule level" in result.output
    assert ESC not in result.output
    assert "\x07" not in result.output


def test_analyze_fields_escapes_field_names(tmp_path):
    rule = write_rule(tmp_path / "rule.yml", field='"field\\e[31mRED"')
    result = invoke_tty(analyze_group, ["fields", "-t", "text_query_test", str(rule)])
    assert result.exit_code == 0, result.output
    assert ESC not in result.output
    assert "field\\x1b[31mRED" in result.output


def test_analyze_fields_group_escapes_field_names(tmp_path):
    rule = write_rule(tmp_path / "rule.yml", field='"field\\e[31mRED"')
    result = invoke_tty(
        analyze_group, ["fields", "-t", "text_query_test", "--group", str(rule)]
    )
    assert result.exit_code == 0, result.output
    assert ESC not in result.output
    assert "field\\x1b[31mRED" in result.output


def test_analyze_logsource_escapes_logsource(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text(RULE_TEMPLATE.format(title="t", level="low", field="fieldA").replace(
        "category: test", 'category: "\\e[31mcat"'
    ))
    result = invoke_tty(analyze_group, ["logsource", "-", str(rule)])
    assert result.exit_code == 0, result.output
    assert ESC not in result.output
    assert "\\x1b[31mcat" in result.output


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_check_escapes_validation_issue_rule_path(tmp_path):
    # The unused detection 'dangling' triggers a validation issue that names the rule file.
    rule = tmp_path / f"issue{ESC}[2K.yml"
    rule.write_text(
        RULE_TEMPLATE.format(title="Title", level="low", field="fieldA")
        + "  dangling:\n    fieldB: y\n"
    )
    result = invoke_tty(check, [str(rule)])
    assert "=== Issues ===" in result.output
    assert "issue\\x1b[2K.yml" in result.output
    assert f"issue{ESC}[2K" not in result.output


OSC_TITLE = "\\e]0;title\\a"  # YAML double-quoted form of an OSC window title sequence


def assert_escaped(result, escaped="\\x1b]0;title\\x07", raw=f"{ESC}]0;title\x07"):
    # A command must not end in an uncaught exception, whose traceback would be printed raw.
    # Output styling of sigma-cli itself (colors) is allowed, so only the rule text is checked.
    assert isinstance(result.exception, (SystemExit, type(None))), repr(result.exception)
    assert raw not in result.output
    assert "\x07" not in result.output
    assert escaped in result.output


def test_check_escapes_collection_errors(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text(f'action: "x{OSC_TITLE}"\ntitle: t\n')
    result = invoke_tty(check, [str(rule)])
    assert "Unknown Sigma collection action" in result.output
    assert_escaped(result)


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_check_escapes_condition_error_summary(tmp_path):
    rule = tmp_path / f"cond{ESC}[2K.yml"
    rule.write_text(
        RULE_TEMPLATE.format(title="t", level="low", field="fieldA").replace(
            "condition: sel", "condition: sel and missing"
        )
    )
    result = invoke_tty(check, [str(rule)])
    assert "Condition error summary" in result.output
    assert_escaped(result, "cond\\x1b[2K.yml", f"cond{ESC}[2K")


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_convert_output_dir_escapes_failed_rule(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / f"rule{ESC}[2K.yml").write_text(
        RULE_TEMPLATE.format(title="t", level="low", field="fieldA|expand").replace(
            ": x\n", ': "%var%"\n'
        )
    )
    result = invoke_tty(
        convert, ["-t", "text_query_test", "-od", str(tmp_path / "out"), str(rules)]
    )
    assert "Failed to convert rule" in result.output
    assert_escaped(result, "rule\\x1b[2K.yml", f"rule{ESC}[2K")


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_convert_output_dir_escapes_refused_path(tmp_path):
    rules = tmp_path / "rules" / f"dir{ESC}[2K"
    rules.mkdir(parents=True)
    write_rule(rules / "rule.yml")
    result = invoke_tty(
        convert,
        [
            "-t", "text_query_test",
            "-od", str(tmp_path / "out"),
            # The ".." component is refused on every Python version. A rule file named "...yml"
            # is not suitable: since Python 3.14 its stem is "...yml" instead of "..".
            "-ot", "{path}/../{stem}",
            str(tmp_path / "rules"),
        ],
    )
    assert "Refusing to write output file" in result.output
    assert_escaped(result, "dir\\x1b[2K", f"dir{ESC}[2K")


@pytest.mark.parametrize(
    "args",
    [
        ["attack", "count", "-", "-"],
        ["logsource", "-", "-"],
        ["fields", "-t", "text_query_test", "-"],
    ],
)
def test_analyze_escapes_rule_loading_errors(args):
    rule = RULE_TEMPLATE.format(title="t", level=f'"{OSC_TITLE}low"', field="fieldA")
    result = CliRunner().invoke(analyze_group, args, input=rule, color=True)
    assert result.exit_code == 1
    assert "not a valid Sigma rule level" in result.output
    assert_escaped(result)


def test_convert_verbose_escapes_traceback():
    rule = RULE_TEMPLATE.format(title="t", level=f'"{OSC_TITLE}low"', field="fieldA")
    result = CliRunner().invoke(
        convert, ["-t", "text_query_test", "--verbose", "-"], input=rule, color=True
    )
    assert result.exit_code == 1
    assert "Traceback" in result.output
    assert_escaped(result)


def write_pipeline(path, content):
    path.write_text(content)
    return str(path)


@pytest.mark.parametrize(
    "command, args",
    [
        (convert, ["-t", "text_query_test"]),
        (analyze_group, ["fields", "-t", "text_query_test"]),
    ],
)
def test_pipeline_loading_errors_are_escaped(tmp_path, command, args):
    pipeline = write_pipeline(
        tmp_path / "pipeline.yml", f'name: p\ntransformations:\n  - type: "x{OSC_TITLE}"\n'
    )
    rule = write_rule(tmp_path / "rule.yml")
    result = invoke_tty(command, args + ["-p", pipeline, str(rule)])
    assert "Error while loading processing pipeline" in result.output
    assert_escaped(result)


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
@pytest.mark.parametrize(
    "command, args",
    [
        (convert, ["-t", "text_query_test"]),
        (analyze_group, ["fields", "-t", "text_query_test"]),
    ],
)
def test_unloadable_pipeline_directory_entry_is_escaped(tmp_path, command, args):
    pipelines = tmp_path / "pipelines"
    (pipelines / f"p{ESC}[2K.yml").mkdir(parents=True)
    rule = write_rule(tmp_path / "rule.yml")
    result = invoke_tty(command, args + ["-p", str(pipelines), str(rule)])
    assert "was not found" in result.output
    assert_escaped(result, "p\\x1b[2K.yml", f"p{ESC}[2K")


@pytest.mark.skipif(platform.system() != "Linux", reason="Terminal escape sequences test requires Linux")
def test_convert_escapes_pipeline_for_other_backend(tmp_path):
    pipelines = tmp_path / "pipelines"
    pipelines.mkdir()
    write_pipeline(
        pipelines / f"p{ESC}[2K.yml", "name: p\nallowed_backends: [other]\ntransformations: []\n"
    )
    rule = write_rule(tmp_path / "rule.yml")
    result = invoke_tty(convert, ["-t", "text_query_test", "-p", str(pipelines), str(rule)])
    assert "is not intended to be used with the target" in result.output
    assert_escaped(result, "p\\x1b[2K.yml", f"p{ESC}[2K")


def convert_to_terminal(args):
    # Write the conversion result to a pseudo-terminal and return what the terminal received.
    import pty  # not available on Windows

    master, slave = pty.openpty()
    try:
        result = CliRunner().invoke(convert, args + ["-o", os.ttyname(slave)])
        received = b""
        while True:
            ready, _, _ = select.select([master], [], [], 0.2)
            if not ready:
                break
            received += os.read(master, 65536)
    finally:
        os.close(slave)
        os.close(master)
    return result, received


@pytest.mark.skipif(platform.system() != "Linux", reason="Pseudo-terminal test requires Linux")
def test_convert_escapes_query_on_terminal(tmp_path):
    write_rule(tmp_path / "rule.yml", field=f'fieldA: "a{OSC_TITLE}b"\n    fieldB')
    result, received = convert_to_terminal(["-t", "text_query_test", str(tmp_path / "rule.yml")])
    assert result.exit_code == 0, result.output
    assert b"\x1b" not in received
    assert b"\x07" not in received
    assert b"a\\x1b]0;title\\x07b" in received


def test_convert_keeps_query_in_file(tmp_path):
    write_rule(tmp_path / "rule.yml", field=f'fieldA: "a{OSC_TITLE}b"\n    fieldB')
    out = tmp_path / "out.txt"
    result = CliRunner().invoke(
        convert, ["-t", "text_query_test", "-o", str(out), str(tmp_path / "rule.yml")]
    )
    assert result.exit_code == 0, result.output
    assert "a\x1b]0;title\x07b" in out.read_text()
