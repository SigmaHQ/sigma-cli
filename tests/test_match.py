import io
import json
import pathlib
import sys
from datetime import datetime, timezone

import pytest
from click.testing import CliRunner

from sigma.collection import SigmaCollection
from sigma.matching import EventLogSource

from sigma.cli.events import ReaderOptions, detect_format, read_events
from sigma.cli.events.base import (
    AlternativeEventLogSource,
    SourcedEvent,
    flatten,
    parse_timestamp,
)
from sigma.cli.events.evtx import flatten_evtx_record, windows_logsource
from sigma.cli.events.text_formats import read_csv, read_json, read_jsonl
from sigma.cli.match import CliSigmaMatcher, detection_fields, match

SYSMON_EVTX = "tests/files/events/sysmon-sample.evtx"
SECURITY_EVTX = "tests/files/events/security-sample.evtx"
LINUX_JSONL = "tests/files/events/linux.jsonl"
LINUX_JSON = "tests/files/events/linux.json"
JSONL_IN_JSON = "tests/files/events/jsonl_in.json"
SECURITY_CSV = "tests/files/events/security.csv"
ECS_PIPELINE = "tests/files/events/ecs_pipeline.yml"
FAILING_PIPELINE = "tests/files/events/failing_pipeline.yml"

try:
    import evtx  # noqa: F401

    has_evtx = True
except ImportError:
    has_evtx = False
requires_evtx = pytest.mark.skipif(not has_evtx, reason="evtx package not installed")


def native(path: str) -> str:
    """Path as reported by sigma match, which uses the platform's path separator."""
    return str(pathlib.Path(path))


def invoke(args, input=None):
    return CliRunner().invoke(match, args, input=input)


def jsonl_output(result):
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


# Command line tests


def test_match_help():
    result = invoke(["--help"])
    assert result.exit_code == 0
    assert "--events" in result.stdout
    assert "evtx" in result.stdout


def test_match_requires_events():
    result = invoke(["tests/files/match"])
    assert result.exit_code == 2
    assert "--events" in result.output


@requires_evtx
def test_match_evtx_sysmon_text():
    result = invoke(["-e", SYSMON_EVTX, "tests/files/match/sysmon_ping.yml"])
    assert result.exit_code == 0, result.output
    assert "[low] Ping Execution (1b4c6c7a-0e6c-4a53-9d2b-3f1c1e0a0001)" in result.stdout
    assert f"event: {native(SYSMON_EVTX)}#1" in result.stdout
    assert "Image: C:\\Windows\\SysWOW64\\PING.EXE" in result.stdout
    assert "CommandLine: ping  -n 6 127.0.0.1" in result.stdout
    assert "20 events processed, 11 matches of 1 rule." in result.stderr


@requires_evtx
def test_match_evtx_correlation_jsonl():
    result = invoke(["-F", "jsonl", "-e", SECURITY_EVTX, "tests/files/match/security_logon.yml"])
    assert result.exit_code == 0, result.output
    matches = jsonl_output(result)
    simple = [m for m in matches if m["rule"]["type"] == "rule"]
    correlations = [m for m in matches if m["rule"]["type"] == "correlation"]
    assert len(simple) == 17
    assert all(m["events"][0]["data"]["EventID"] == 4624 for m in simple)
    assert simple[0]["events"][0]["logsource"] == {"product": "windows", "service": "security"}
    assert simple[0]["events"][0]["source"] == native(SECURITY_EVTX)
    assert simple[0]["rule"]["file"].endswith("security_logon.yml")
    assert len(correlations) > 0
    first = correlations[0]
    assert first["rule"]["title"] == "Many Service Logons"
    assert first["group_values"] == {"TargetUserName": "SYSTEM"}
    assert len(first["events"]) == 5


@requires_evtx
def test_match_evtx_logsource_override():
    # The Sysmon events are declared as Security events, the process_creation rule can't match.
    result = invoke(
        ["--product", "windows", "--service", "security", "-e", SYSMON_EVTX, "tests/files/match"]
    )
    assert result.exit_code == 0, result.output
    assert "Ping Execution" not in result.stdout


def test_match_jsonl_with_pipeline_and_flattening():
    result = invoke(
        [
            "-F",
            "jsonl",
            "-p",
            ECS_PIPELINE,
            "--product",
            "linux",
            "--category",
            "process_creation",
            "-e",
            LINUX_JSONL,
            "tests/files/match_linux",
        ]
    )
    assert result.exit_code == 0, result.output
    matches = jsonl_output(result)
    assert len(matches) == 1
    event = matches[0]["events"][0]
    assert event["record"] == 1
    assert event["data"]["process.executable"] == "/usr/bin/curl"
    assert event["timestamp"] == "2024-01-01T12:00:00+00:00"
    assert matches[0]["timestamp"] == "2024-01-01T12:00:00+00:00"


def test_match_jsonl_no_flatten():
    result = invoke(
        [
            "--no-flatten",
            "-p",
            ECS_PIPELINE,
            "--product",
            "linux",
            "--category",
            "process_creation",
            "-e",
            LINUX_JSONL,
            "tests/files/match_linux",
        ]
    )
    assert result.exit_code == 0, result.output
    # pySigma >= 2.3.0 resolves dotted field names in nested objects, so the rule also matches
    # without flattening.
    assert "Download with curl" in result.stdout


def test_match_keyword_raw_line():
    result = invoke(["--product", "linux", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 0, result.output
    assert "[critical] Payload Keyword" in result.stdout
    assert "1 match of 1 rule" in result.stderr


def test_match_json_array_and_epoch_timestamps():
    result = invoke(
        [
            "-F",
            "jsonl",
            "--product",
            "linux",
            "--category",
            "process_creation",
            "-e",
            LINUX_JSON,
            "tests/files/match_linux",
        ]
    )
    assert result.exit_code == 0, result.output
    matches = jsonl_output(result)
    assert len(matches) == 1
    assert matches[0]["timestamp"] == "2024-01-01T12:00:00+00:00"


def test_match_json_falls_back_to_jsonl():
    result = invoke(
        [
            "-F",
            "jsonl",
            "--product",
            "linux",
            "--category",
            "process_creation",
            "-e",
            JSONL_IN_JSON,
            "tests/files/match_linux",
        ]
    )
    assert result.exit_code == 0, result.output
    assert len(jsonl_output(result)) == 1
    assert "no timestamp field found" in result.stderr


def test_match_csv_number_conversion():
    result = invoke(
        [
            "-F",
            "jsonl",
            "--product",
            "windows",
            "--service",
            "security",
            "-e",
            SECURITY_CSV,
            "tests/files/match/security_logon.yml",
            "tests/files/match_security",
        ]
    )
    assert result.exit_code == 0, result.output
    matches = jsonl_output(result)
    titles = [m["rule"]["title"] for m in matches]
    # EventID/LogonType are matched as numbers, LogonId '007' keeps its leading zeros.
    assert titles == ["Service Logon", "Failed Logon"]
    assert matches[1]["events"][0]["data"]["LogonId"] == "007"


def test_match_stdin():
    with open(LINUX_JSONL) as f:
        content = f.read()
    result = invoke(
        ["--product", "linux", "--category", "process_creation", "-p", ECS_PIPELINE, "-e", "-", "tests/files/match_linux"],
        input=content,
    )
    assert result.exit_code == 0, result.output
    assert "event: <stdin>#1" in result.stdout


def test_match_stdin_only_once():
    result = invoke(["-e", "-", "-"], input="")
    assert result.exit_code == 2
    assert "only be used once" in result.output


def test_match_missing_logsource():
    result = invoke(["-e", LINUX_JSONL, "tests/files/match_linux"])
    assert result.exit_code == 2
    assert f"No log source given for {native(LINUX_JSONL)}" in result.output


def test_match_quiet():
    result = invoke(["-q", "--product", "linux", "--category", "process_creation", "-e", JSONL_IN_JSON, "tests/files/match_linux"])
    assert result.exit_code == 0, result.output
    assert "Download with curl" in result.stdout
    assert result.stderr.strip() in ("", "Parsing Sigma rules")


def test_cli_matcher_empty_logsource():
    matcher = CliSigmaMatcher(SigmaCollection.from_yaml(registry_rules))
    assert matcher.match(make_event({"TargetObject": "Run"}, EventLogSource())) == []


def test_match_ignore_logsource():
    result = invoke(["--ignore-logsource", "-p", ECS_PIPELINE, "-e", LINUX_JSONL, "tests/files/match_linux"])
    assert result.exit_code == 0, result.output
    assert "Download with curl" in result.stdout


def test_match_ignore_logsource_conflict():
    result = invoke(["--ignore-logsource", "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_linux"])
    assert result.exit_code == 2
    assert "can't be combined" in result.output


def test_match_fail_on_match():
    args = ["--fail-on-match", "--product", "linux", "-e", LINUX_JSONL]
    result = invoke(args + ["tests/files/match_misc"])
    assert result.exit_code == 1
    result = invoke(args + ["tests/files/match_security"])
    assert result.exit_code == 0


def test_match_json_output():
    result = invoke(["-F", "json", "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 0, result.output
    matches = json.loads(result.stdout)
    assert len(matches) == 1
    assert matches[0]["rule"]["level"] == "critical"


def test_match_json_output_empty():
    result = invoke(["-F", "json", "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_security"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []


def test_match_output_file(tmp_path):
    output = tmp_path / "matches.jsonl"
    result = invoke(["-F", "jsonl", "-o", str(output), "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 0, result.output
    assert len(output.read_text().splitlines()) == 1


def test_match_unsupported_rule_fails():
    result = invoke(["-p", FAILING_PIPELINE, "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 1
    assert "can't be used for matching" in result.output
    assert "--skip-unsupported" in result.output


def test_match_unsupported_rule_skipped():
    result = invoke(
        [
            "-s",
            "-p",
            FAILING_PIPELINE,
            "-p",
            ECS_PIPELINE,
            "--product",
            "linux",
            "--category",
            "process_creation",
            "-e",
            LINUX_JSONL,
            "tests/files/match_misc",
            "tests/files/match_linux",
        ]
    )
    assert result.exit_code == 0, result.output
    assert "Skipped rule 'Payload Keyword'" in result.stderr
    assert "Download with curl" in result.stdout
    assert "Payload Keyword" not in result.stdout


def test_match_no_usable_rules():
    result = invoke(["-s", "-p", FAILING_PIPELINE, "--product", "linux", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 1
    assert "No rules to match" in result.output


def test_match_unknown_pipeline():
    result = invoke(["-p", "does_not_exist", "-e", LINUX_JSONL, "tests/files/match_misc"])
    assert result.exit_code == 2
    assert "was not found" in result.output


def test_match_invalid_rule():
    result = invoke(["-e", LINUX_JSONL, "tests/files/invalid"])
    assert result.exit_code != 0
    assert "Errors found in Sigma rules" in result.output


def test_match_invalid_event(tmp_path):
    events = tmp_path / "events.jsonl"
    events.write_text('{"Image": "/usr/bin/curl"}\nnot json\n[1, 2]\n{"Image": "/usr/bin/curl"}\n')
    args = ["--product", "linux", "--category", "process_creation", "-e", str(events), "tests/files/match_linux"]
    result = invoke(args)
    assert result.exit_code == 1
    assert f"{events}:2: invalid JSON" in result.output

    result = invoke(["--skip-invalid"] + args)
    assert result.exit_code == 0, result.output
    assert "skipped" in result.stderr
    assert "array" not in result.stderr
    assert "JSON value is not an object" in result.stderr
    assert "2 matches of 1 rule" in result.stderr


def test_match_invalid_csv_row(tmp_path):
    events = tmp_path / "events.csv"
    events.write_text("Image,CommandLine\n/usr/bin/curl,curl,extra\n")
    result = invoke(["--product", "linux", "-e", str(events), "tests/files/match_linux"])
    assert result.exit_code == 1
    assert "more values than the header" in result.output


@pytest.mark.parametrize(
    "name,content",
    [
        ("events.csv", '"Image","User"\r\n"/usr/bin/curl","root"\r\n'),
        ("events.jsonl", '{"Image": "/usr/bin/curl"}\n'),
        ("events.json", '[{"Image": "/usr/bin/curl"}]'),
    ],
)
@pytest.mark.parametrize("encoding", ["utf-8", "UTF8"])
def test_match_events_with_bom(tmp_path, name, content, encoding):
    events = tmp_path / name
    events.write_text(content, encoding="utf-8-sig", newline="")
    args = ["--encoding", encoding, "--product", "linux", "--category", "process_creation", "tests/files/match_linux"]
    result = invoke(["-e", str(events)] + args)
    assert result.exit_code == 0, result.output
    assert "1 match of 1 rule" in result.stderr

    result = invoke(["-e", "-", "-f", events.suffix[1:]] + args, input=events.read_bytes())
    assert result.exit_code == 0, result.output
    assert "1 match of 1 rule" in result.stderr


def test_match_timestamp_field(tmp_path):
    events = tmp_path / "events.jsonl"
    events.write_text('{"when": "2020-05-01 10:00:00", "Image": "/usr/bin/curl"}\n')
    result = invoke(
        ["-F", "jsonl", "--timestamp-field", "when", "--product", "linux", "--category", "process_creation", "-e", str(events), "tests/files/match_linux"]
    )
    assert result.exit_code == 0, result.output
    assert jsonl_output(result)[0]["timestamp"] == "2020-05-01T10:00:00+00:00"

    events.write_text('{"Image": "/usr/bin/curl"}\n')
    result = invoke(
        ["--timestamp-field", "when", "--product", "linux", "--category", "process_creation", "-e", str(events), "tests/files/match_linux"]
    )
    assert "timestamp field 'when' is missing" in result.stderr


def test_match_text_output_escapes_control_chars(tmp_path):
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"Image": "/usr/bin/curl\x1b[31m"}) + "\n")
    rule = tmp_path / "rule.yml"
    rule.write_text(
        """
title: Escape Test
status: test
logsource:
    product: linux
detection:
    selection:
        Image|startswith: '/usr/bin/curl'
    condition: selection
"""
    )
    result = invoke(["--product", "linux", "-e", str(events), str(rule)])
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.stdout
    assert "\x1b" not in result.stderr
    assert "\\x1b[31m" in result.stdout


def test_match_evtx_missing_dependency(monkeypatch):
    monkeypatch.setitem(sys.modules, "evtx", None)
    result = invoke(["-e", SYSMON_EVTX, "tests/files/match"])
    assert result.exit_code == 1
    assert "pip install sigma-cli[evtx]" in result.output


def test_match_invalid_evtx(tmp_path):
    if not has_evtx:
        pytest.skip("evtx package not installed")
    events = tmp_path / "broken.evtx"
    events.write_bytes(b"this is not an evtx file")
    result = invoke(["-e", str(events), "tests/files/match"])
    assert result.exit_code == 1
    assert "broken.evtx" in result.output


def test_match_main_cli_registration(monkeypatch):
    import sigma.cli.main as main_module

    monkeypatch.setattr(sys, "argv", ["sigma", "match", "--help"])
    with pytest.raises(SystemExit) as e:
        main_module.main()
    assert e.value.code == 0
    assert main_module.cli.commands["match"] is match


# Unit tests


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2024-01-01T12:00:00Z", datetime(2024, 1, 1, 12, tzinfo=timezone.utc)),
        ("2017-12-26T13:10:29.1368792Z", datetime(2017, 12, 26, 13, 10, 29, 136879, tzinfo=timezone.utc)),
        ("2017-12-26T13:10:29.1368792Z UTC", datetime(2017, 12, 26, 13, 10, 29, 136879, tzinfo=timezone.utc)),
        ("2024-01-01 12:00:00", datetime(2024, 1, 1, 12, tzinfo=timezone.utc)),
        (1704110400, datetime(2024, 1, 1, 12, tzinfo=timezone.utc)),
        (1704110400000, datetime(2024, 1, 1, 12, tzinfo=timezone.utc)),
        ("1704110400", datetime(2024, 1, 1, 12, tzinfo=timezone.utc)),
        ("not a timestamp", None),
        (True, None),
        (None, None),
    ],
)
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


def test_flatten():
    assert flatten({"a": {"b": {"c": 1}, "d": [1, {"x": 2}]}, "e": {}, "f": None}) == {
        "a.b.c": 1,
        "a.d": [1, {"x": 2}],
        "e": {},
        "f": None,
    }


@pytest.mark.parametrize(
    "name,expected",
    [
        ("a.jsonl", "jsonl"),
        ("a.NDJSON", "jsonl"),
        ("a.json", "json"),
        ("a.csv", "csv"),
        ("a.EVTX", "evtx"),
        ("a.log", "jsonl"),
    ],
)
def test_detect_format(name, expected):
    assert detect_format(pathlib.Path(name)) == expected


def test_read_jsonl_records_and_raw():
    events = list(read_jsonl(io.StringIO('{"a": 1}\n\n{"a": 2}\r\n'), "x", ReaderOptions()))
    assert [(e.record, e.data, e.raw) for e in events] == [
        (1, {"a": 1}, '{"a": 1}'),
        (3, {"a": 2}, '{"a": 2}'),
    ]
    assert all(e.logsource == EventLogSource() for e in events)


def test_read_json_single_object():
    logsource = EventLogSource(product="test")
    events = list(read_json(io.StringIO('{"a": {"b": 1}}'), "x", ReaderOptions(logsource=logsource)))
    assert len(events) == 1
    assert events[0].data == {"a.b": 1}
    assert events[0].logsource == logsource


def test_read_json_invalid():
    from sigma.cli.events import EventReaderError

    with pytest.raises(EventReaderError, match="invalid JSON"):
        list(read_json(io.StringIO("{"), "x", ReaderOptions()))
    with pytest.raises(EventReaderError, match="must be an object"):
        list(read_json(io.StringIO("42"), "x", ReaderOptions()))


def test_read_csv_empty_and_short_rows():
    assert list(read_csv(io.StringIO(""), "x", ReaderOptions())) == []
    events = list(read_csv(io.StringIO("a,b,c\n1,-2\n"), "x", ReaderOptions()))
    assert events[0].data == {"a": 1, "b": -2}
    assert events[0].record == 2


def test_read_events_directory_error(tmp_path):
    from sigma.cli.events import EventReaderError

    with pytest.raises(EventReaderError):
        list(read_events(pathlib.Path(tmp_path), "jsonl", ReaderOptions()))
    with pytest.raises(EventReaderError, match="is a directory"):
        list(read_events(pathlib.Path(tmp_path), "evtx", ReaderOptions()))


def test_flatten_evtx_record():
    record = {
        "Event": {
            "#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
            "System": {
                "Provider": {"#attributes": {"Name": "Service Control Manager", "Guid": "{guid}"}},
                "EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7036},
                "Channel": "System",
                "TimeCreated": {"#attributes": {"SystemTime": "2020-01-01T00:00:00.0Z"}},
            },
            "EventData": {"Data": ["Windows Update", "running"], "Binary": "ABCD"},
            "UserData": {
                "EventXML": {
                    "#attributes": {"xmlns": "Event_NS"},
                    "Param1": "value",
                    "Channel": "must not overwrite",
                }
            },
        }
    }
    assert flatten_evtx_record(record) == {
        "Provider_Name": "Service Control Manager",
        "Provider_Guid": "{guid}",
        "EventID": 7036,
        "EventID_Qualifiers": 16384,
        "Channel": "System",
        "TimeCreated_SystemTime": "2020-01-01T00:00:00.0Z",
        "Data": "Windows Update\nrunning",
        "Binary": "ABCD",
        "Param1": "value",
    }


def test_flatten_evtx_record_scalar_event_data():
    assert flatten_evtx_record({"Event": {"EventData": None, "UserData": {"x": "y"}}}) == {"UserData": "y"}
    assert flatten_evtx_record({"Event": {"EventData": "text"}}) == {"EventData": "text"}


def ls(category=None, service=None):
    return EventLogSource(category=category, product="windows", service=service)


@pytest.mark.parametrize(
    "data,expected",
    [
        ({"Channel": "Security", "EventID": 4624}, [ls(service="security")]),
        ({"Channel": "Some/Unknown", "EventID": 1}, [ls()]),
        ({}, [ls()]),
        (
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1},
            [ls("process_creation", "sysmon")],
        ),
        (
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 99},
            [ls(service="sysmon")],
        ),
        (
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 12, "EventType": "CreateKey"},
            [ls("registry_add", "sysmon"), ls("registry_event", "sysmon")],
        ),
        (
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 12, "EventType": "DeleteValue"},
            [ls("registry_delete", "sysmon"), ls("registry_event", "sysmon")],
        ),
        (
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 13},
            [ls("registry_set", "sysmon"), ls("registry_event", "sysmon")],
        ),
        (
            {"Channel": "Microsoft-Windows-PowerShell/Operational", "EventID": 4104},
            [ls("ps_script", "powershell")],
        ),
        (
            {"Channel": "Windows PowerShell", "EventID": 400},
            [ls("ps_classic_start", "powershell-classic")],
        ),
        (
            {"Channel": "Microsoft-Windows-LDAP-Client/Debug", "EventID": 30},
            [ls(service="ldap"), ls(service="ldap_debug")],
        ),
    ],
)
def test_windows_logsource(data, expected):
    result = windows_logsource(data)
    if isinstance(result, AlternativeEventLogSource):
        assert list(result.all()) == expected
        assert result.as_tuple() == expected[0].as_tuple()
    else:
        assert [result] == expected


def test_alternative_logsource_from_alternatives():
    assert AlternativeEventLogSource.from_alternatives([]) == EventLogSource()
    single = EventLogSource(product="x")
    assert AlternativeEventLogSource.from_alternatives([single, single]) is single


registry_rules = """
title: Registry Event
id: 00000000-0000-0000-0000-000000000001
status: test
logsource:
    category: registry_event
    product: windows
detection:
    selection:
        TargetObject|contains: 'Run'
    condition: selection
---
title: Registry Set
id: 00000000-0000-0000-0000-000000000002
status: test
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: 'Run'
    condition: selection
---
title: Any Sysmon
id: 00000000-0000-0000-0000-000000000003
status: test
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        TargetObject|contains: 'Run'
    condition: selection
---
title: Process Creation
id: 00000000-0000-0000-0000-000000000004
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        TargetObject|contains: 'Run'
    condition: selection
"""


def make_event(data, logsource):
    return SourcedEvent(timestamp=datetime.now(timezone.utc), logsource=logsource, data=data)


def test_cli_matcher_alternative_logsources():
    data = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 13, "TargetObject": "HKLM\\...\\Run\\x"}
    matcher = CliSigmaMatcher(SigmaCollection.from_yaml(registry_rules))
    titles = [m.rule.title for m in matcher.match(make_event(data, windows_logsource(data)))]
    # Every rule matches at most once although the event has two log sources.
    assert sorted(titles) == ["Any Sysmon", "Registry Event", "Registry Set"]
    # cached dispatch gives the same result
    titles = [m.rule.title for m in matcher.match(make_event(data, windows_logsource(data)))]
    assert sorted(titles) == ["Any Sysmon", "Registry Event", "Registry Set"]


def test_cli_matcher_ignore_logsource():
    data = {"TargetObject": "Run"}
    matcher = CliSigmaMatcher(SigmaCollection.from_yaml(registry_rules), ignore_logsource=True)
    assert len(matcher.match(make_event(data, EventLogSource()))) == 4


def test_detection_fields():
    collection = SigmaCollection.from_yaml(
        """
title: Test
status: test
logsource:
    product: windows
detection:
    sel1:
        - Image|endswith: a
        - CommandLine: b
    sel2:
        Image: c
        ParentImage: d
    keywords:
        - kw
    condition: (sel1 and sel2) or keywords
"""
    )
    assert detection_fields(collection.rules[0]) == ["Image", "CommandLine", "ParentImage"]


def test_match_verbose_error_traceback_escapes_control_chars(monkeypatch, tmp_path):
    """The traceback printed by --verbose must not pass through terminal escape sequences."""
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"Image": "/usr/bin/curl"}) + "\n")

    def failing_matcher(*args, **kwargs):
        raise ValueError("bad value \x1b]0;PWNED\x07 \x9b31m")

    monkeypatch.setattr("sigma.cli.match.CliSigmaMatcher", failing_matcher)
    result = invoke(
        ["--verbose", "--product", "linux", "-e", str(events), "tests/files/match_linux"]
    )
    assert result.exit_code != 0
    output = result.stdout + result.stderr
    assert "ValueError" in output
    assert "\x1b" not in output
    assert "\x07" not in output
    assert "\x9b" not in output
    assert "\\x1b]0;PWNED\\x07" in output
