"""
``sigma match``: match log events against Sigma rules with the pySigma matching engine.
"""

from __future__ import annotations

import json
import pathlib
from collections import Counter
from datetime import datetime
from typing import IO, Any

import click
from prettytable import PrettyTable

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaError,
    SigmaPipelineNotAllowedForBackendError,
    SigmaPipelineNotFoundError,
)
from sigma.matching import EventLogSource, SigmaMatch, SigmaMatcher
from sigma.matching.compiler import MatchCompiler
from sigma.matching.rule_matcher import SigmaRuleMatcher
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
from sigma.rule.rule import SigmaRule, SigmaRuleBase

from sigma.cli.convert import resolve_pipelines
from sigma.cli.events import (
    AlternativeEventLogSource,
    EventReaderError,
    ReaderOptions,
    detect_format,
    format_descriptions,
    read_events,
    readers,
)
from sigma.cli.pysigma import build_sigma_policy, policy_limit_options
from sigma.cli.rules import check_rule_errors, echo_traceback, escape_control_chars, load_rules


class CliSigmaMatcher(SigmaMatcher):
    """
    SigmaMatcher with support for events that belong to multiple log sources, an option to ignore
    log sources completely and caching of the log source dispatch.
    """

    def __init__(self, *args: Any, ignore_logsource: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._ignore_logsource = ignore_logsource
        self._rule_matchers = self.rule_matchers  # rule_matchers returns a new list on each access
        self._matcher_cache: dict[tuple[str | None, str | None, str | None], list[SigmaRuleMatcher]] = {}

    def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
        if self._ignore_logsource:
            return self._rule_matchers
        if isinstance(logsource, AlternativeEventLogSource):
            alternatives = logsource.all()
        else:
            alternatives = (logsource,)

        result: dict[int, SigmaRuleMatcher] = {}  # deduplicated by identity, ordered
        for alternative in alternatives:
            key = (alternative.category, alternative.product, alternative.service)
            try:
                matchers = self._matcher_cache[key]
            except KeyError:
                matchers = super().get_matchers(EventLogSource(*key))
                self._matcher_cache[key] = matchers
            for matcher in matchers:
                result.setdefault(id(matcher), matcher)
        return list(result.values())

def prepare_rules(
    rule_collection: SigmaCollection,
    pipeline: ProcessingPipeline | None,
    policy,
    skip_unsupported: bool,
) -> tuple[SigmaCollection, list[tuple[SigmaRuleBase, Exception]]]:
    """
    Apply the processing pipeline and check that every rule can be compiled by the matching
    engine. Returns the collection of usable rules and the list of unsupported rules with errors.
    Raises a ClickException on the first error unless *skip_unsupported* is set.
    """
    compiler = MatchCompiler(policy=policy)
    usable: list[SigmaRuleBase] = []
    unsupported: list[tuple[SigmaRuleBase, Exception]] = []
    for rule in rule_collection.rules:
        try:
            if pipeline is not None:
                pipeline.apply(rule)
            if isinstance(rule, SigmaRule):
                compiler.compile_rule(rule)
            usable.append(rule)
        except (SigmaError, NotImplementedError, ValueError, TypeError) as e:
            if not skip_unsupported:
                raise click.ClickException(
                    f"Rule '{escape_control_chars(rule_display_name(rule))}' can't be used for matching: "
                    + escape_control_chars(e)
                    + "\nUse --skip-unsupported to ignore such rules."
                )
            unsupported.append((rule, e))
    collection = SigmaCollection(usable, resolve_references=False)
    return collection, unsupported


def rule_display_name(rule: SigmaRuleBase) -> str:
    return rule.title or rule.name or str(rule.id or "unknown rule")


def detection_fields(rule: SigmaRuleBase) -> list[str]:
    """Field names referenced in the detection of a rule in the order of their appearance."""
    fields: dict[str, None] = {}

    def _walk(item: SigmaDetection | SigmaDetectionItem) -> None:
        if isinstance(item, SigmaDetection):
            for sub_item in item.detection_items:
                _walk(sub_item)
        elif isinstance(item, SigmaDetectionItem) and item.field is not None:
            fields.setdefault(item.field, None)

    if isinstance(rule, SigmaRule):
        for detection in rule.detection.detections.values():
            _walk(detection)
    return list(fields)


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (set, tuple)):
        return list(value)
    return str(value)


def _logsource_dict(logsource: EventLogSource) -> dict[str, Any]:
    def _single(ls: EventLogSource) -> dict[str, str]:
        return {
            k: v
            for k, v in (
                ("category", ls.category),
                ("product", ls.product),
                ("service", ls.service),
            )
            if v is not None
        }

    if isinstance(logsource, AlternativeEventLogSource):
        return {"alternatives": [_single(ls) for ls in logsource.all()]}
    return _single(logsource)


def match_to_dict(match: SigmaMatch) -> dict[str, Any]:
    rule = match.rule
    rule_dict: dict[str, Any] = {
        "id": str(rule.id) if rule.id is not None else None,
        "name": rule.name,
        "title": rule.title,
        "level": str(rule.level) if rule.level is not None else None,
        "type": "correlation" if isinstance(rule, SigmaCorrelationRule) else "rule",
    }
    if rule.source is not None:
        rule_dict["file"] = str(rule.source.path)
    result: dict[str, Any] = {
        "rule": rule_dict,
        "timestamp": match.timestamp,
    }
    if match.group_values is not None:
        result["group_values"] = match.group_values
    result["events"] = [
        {
            "source": getattr(event, "source", None),
            "record": getattr(event, "record", None),
            "timestamp": event.timestamp,
            "logsource": _logsource_dict(event.logsource),
            "data": event.data,
        }
        for event in match.events
    ]
    return result


level_colors = {
    "informational": {"fg": "blue"},
    "low": {"fg": "green"},
    "medium": {"fg": "yellow"},
    "high": {"fg": "red"},
    "critical": {"fg": "red", "bold": True},
}


def _event_location(event) -> str:
    source = getattr(event, "source", None)
    record = getattr(event, "record", None)
    if source is None:
        return ""
    return f"{source}#{record}" if record is not None else source


def format_text_match(match: SigmaMatch, fields_cache: dict[int, list[str]]) -> str:
    rule = match.rule
    level = str(rule.level) if rule.level is not None else "-"
    lines = [
        " ".join(
            [
                match.timestamp.isoformat(),
                click.style(f"[{level}]", **level_colors.get(level, {})),
                click.style(escape_control_chars(rule_display_name(rule)), bold=True),
                f"({escape_control_chars(rule.id or rule.name or '-')})",
            ]
        )
    ]
    if isinstance(rule, SigmaCorrelationRule):
        if match.group_values:
            lines.append(
                "  group: "
                + ", ".join(
                    f"{escape_control_chars(k)}={escape_control_chars(v)}"
                    for k, v in match.group_values.items()
                )
            )
        locations = [_event_location(event) for event in match.events]
        lines.append(f"  events: {len(match.events)}")
        for location in locations[:5]:
            if location:
                lines.append(f"    {escape_control_chars(location)}")
        if len(locations) > 5:
            lines.append(f"    ... {len(locations) - 5} more")
    else:
        event = match.events[0]
        location = _event_location(event)
        if location:
            lines.append(f"  event: {escape_control_chars(location)}")
        fields = fields_cache.get(id(rule))
        if fields is None:
            fields = fields_cache[id(rule)] = detection_fields(rule)
        for field in fields:
            if field in event.data:
                lines.append(
                    f"  {escape_control_chars(field)}: {escape_control_chars(event.data[field])}"
                )
    return "\n".join(lines)


class MatchWriter:
    """Writes matches in the selected output format."""

    def __init__(self, output: IO[str], output_format: str, color: bool | None):
        self.output = output
        self.format = output_format
        self.color = color
        self.count = 0
        self._fields_cache: dict[int, list[str]] = {}
        if output_format == "json":
            self.output.write("[")

    def write(self, match: SigmaMatch) -> None:
        if self.format == "text":
            click.echo(format_text_match(match, self._fields_cache), self.output, color=self.color)
        elif self.format == "jsonl":
            self.output.write(json.dumps(match_to_dict(match), default=_json_default) + "\n")
        elif self.format == "json":
            self.output.write(("," if self.count else "") + "\n  ")
            self.output.write(json.dumps(match_to_dict(match), default=_json_default))
        self.count += 1

    def close(self) -> None:
        if self.format == "json":
            self.output.write("\n]\n" if self.count else "]\n")
        self.output.flush()


def effective_format(path: pathlib.Path, event_format: str | None) -> str:
    if event_format is not None:
        return event_format
    return "jsonl" if path == pathlib.Path("-") else detect_format(path)


def build_cli_logsource(category, product, service) -> EventLogSource | None:
    if category is None and product is None and service is None:
        return None
    return EventLogSource(category=category, product=product, service=service)


@click.command(name="match")
@click.option(
    "--events",
    "-e",
    "events",
    multiple=True,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
    help="Log file to match against the rules. Can be given multiple times. '-' reads from standard input. Events are processed in the given order.",
)
@click.option(
    "--format",
    "-f",
    "event_format",
    type=click.Choice(list(readers.keys())),
    default=None,
    help="Event format. Detected from the file extension if not given (.jsonl/.ndjson, .json, .csv, .evtx), defaults to jsonl for other files and standard input. "
    + "; ".join(f"{name}: {desc}" for name, desc in format_descriptions.items()),
)
@click.option(
    "--pipeline",
    "-p",
    multiple=True,
    help="Processing pipelines as identifiers ("
    + click.style("sigma list pipelines", bold=True, fg="green")
    + ") or YAML files that are applied to the rules before matching, e.g. for field name mappings.",
)
@click.option(
    "--filter",
    multiple=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
    help="Select filters/exclusions to apply to the rules. Multiple Sigma meta filters can be applied.",
)
@click.option(
    "--file-pattern",
    "-P",
    default="*.yml",
    show_default=True,
    help="Pattern for file names to be included in recursion into rule directories.",
)
@click.option("--product", default=None, help="Log source product of the events, e.g. windows.")
@click.option("--category", default=None, help="Log source category of the events, e.g. process_creation.")
@click.option("--service", default=None, help="Log source service of the events, e.g. security.")
@click.option(
    "--ignore-logsource",
    is_flag=True,
    default=False,
    help="Match all rules against all events regardless of their log sources.",
)
@click.option(
    "--timestamp-field",
    default=None,
    help="Field that contains the event timestamp. Well-known timestamp fields are used if not given.",
)
@click.option(
    "--flatten/--no-flatten",
    default=True,
    show_default=True,
    help="Flatten nested JSON objects into dotted field names (process.command_line).",
)
@click.option(
    "--encoding",
    default="utf-8",
    show_default=True,
    help="Encoding of text event files.",
)
@click.option(
    "--skip-invalid",
    is_flag=True,
    default=False,
    help="Skip invalid events with a warning instead of aborting.",
)
@click.option(
    "--skip-unsupported/--fail-unsupported",
    "-s/",
    default=False,
    help="Skip rules that can't be handled by the matching engine.",
)
@click.option(
    "--output-format",
    "-F",
    type=click.Choice(["text", "json", "jsonl"]),
    default="text",
    show_default=True,
    help="Output format of matches.",
)
@click.option(
    "--output",
    "-o",
    type=click.File("w", encoding="utf-8"),
    default="-",
    show_default=True,
    help="Write matches to the specified file. '-' writes to standard output.",
)
@click.option(
    "--max-events-per-match",
    type=click.IntRange(min=1),
    default=100,
    show_default=True,
    help="Maximum number of events stored in a correlation rule match.",
)
@click.option(
    "--max-correlation-state",
    type=click.IntRange(min=1),
    default=None,
    help="Maximum number of matches kept per correlation group. Unlimited if not given.",
)
@click.option(
    "--fail-on-match",
    is_flag=True,
    default=False,
    help="Exit with code 1 if any rule matched.",
)
@click.option(
    "--quiet",
    "-q",
    is_flag=True,
    default=False,
    help="Don't print warnings and the match summary to standard error.",
)
@click.option(
    "--policy",
    "policy_profile",
    type=click.Choice(["safe", "trusted"]),
    default=None,
    help="Security policy profile: 'safe' (RE2 regex, restrictive) or 'trusted' (Python regex, permissive). Defaults to the pySigma default policy.",
)
@click.option(
    "--regex-engine",
    type=click.Choice(["re2", "python"]),
    default=None,
    help="Override the regex engine independently of --policy: 're2' (DoS-safe) or 'python' (broader support).",
)
@click.option(
    "--allow-external-sources",
    is_flag=True,
    default=False,
    help="Allow transformations that load data from external sources (files, HTTP, commands).",
)
@click.option(
    "--enable-template-vars",
    is_flag=True,
    default=False,
    help="Enable template variable support in processing pipeline. WARNING: This feature can be dangerous and allow arbitrary code execution if used with untrusted Sigma rules.",
)
@click.option(
    "--template-vars-path",
    multiple=True,
    type=click.Path(exists=True, path_type=pathlib.Path),
    help="Allowed paths for template variable expansion. Can be specified multiple times.",
)
@policy_limit_options
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Verbose output.",
)
@click.argument(
    "input",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
)
@click.pass_context
def match(
    ctx: click.Context,
    events,
    event_format,
    pipeline,
    filter,
    file_pattern,
    product,
    category,
    service,
    ignore_logsource,
    timestamp_field,
    flatten,
    encoding,
    skip_invalid,
    skip_unsupported,
    output_format,
    output,
    max_events_per_match,
    max_correlation_state,
    fail_on_match,
    quiet,
    policy_profile,
    regex_engine,
    allow_external_sources,
    enable_template_vars,
    template_vars_path,
    verbose,
    input,
    **policy_limits,
):
    """
    Match log events against Sigma rules.

    INPUT are Sigma rule files or directories, log files are given with --events. Supported event
    formats are JSON Lines, JSON, CSV and Windows EVTX files. The log source of EVTX events is
    derived from the channel and event ID, for other formats it can be set with --product,
    --category and --service.
    """
    stdin_inputs = [p for p in input + filter + events if p == pathlib.Path("-")]
    if len(stdin_inputs) > 1:
        raise click.UsageError("Standard input ('-') can only be used once.")

    def warn(message: str) -> None:
        if not quiet:
            click.echo(click.style("Warning: ", fg="yellow") + escape_control_chars(message), err=True)

    policy = build_sigma_policy(
        policy_profile, regex_engine, enable_template_vars, template_vars_path, allow_external_sources, policy_limits
    )

    processing_pipeline = None
    if pipeline:
        try:
            processing_pipeline = resolve_pipelines(pipeline, None, policy)
        except SigmaPipelineNotFoundError as e:
            raise click.UsageError(
                f"The pipeline '{escape_control_chars(e.spec)}' was not found.\n"
                + "List all installed processing pipelines with: "
                + click.style("sigma list pipelines", bold=True, fg="green")
            )
        except (SigmaPipelineNotAllowedForBackendError, SigmaError) as e:
            raise click.UsageError(
                f"Error while loading processing pipeline: {escape_control_chars(e)}"
            )

    try:
        rule_collection = load_rules(input + filter, file_pattern, policy=policy)
    except SigmaError as e:
        raise click.ClickException("Error while loading rules: " + escape_control_chars(e))
    check_rule_errors(rule_collection)

    rule_collection, unsupported = prepare_rules(
        rule_collection, processing_pipeline, policy, skip_unsupported
    )
    for rule, error in unsupported:
        warn(f"Skipped rule '{rule_display_name(rule)}': {error}")
    if not rule_collection.rules:
        raise click.ClickException("No rules to match.")

    cli_logsource = build_cli_logsource(category, product, service)
    if cli_logsource is not None and ignore_logsource:
        raise click.UsageError(
            "--ignore-logsource can't be combined with --product, --category or --service."
        )
    if cli_logsource is None and not ignore_logsource:
        non_evtx = [path for path in events if effective_format(path, event_format) != "evtx"]
        if non_evtx:
            raise click.UsageError(
                "No log source given for "
                + ", ".join(escape_control_chars(p) for p in non_evtx)
                + ". Rules are only matched against events of their log source. Declare the log "
                "source of the events with --product, --category and --service or match all rules "
                "with --ignore-logsource."
            )

    options = ReaderOptions(
        logsource=cli_logsource,
        timestamp_field=timestamp_field,
        flatten=flatten,
        encoding=encoding,
        skip_invalid=skip_invalid,
        warn=warn,
    )

    try:
        matcher = CliSigmaMatcher(
            rule_collection,
            policy=policy,
            max_events_per_match=max_events_per_match,
            max_correlation_state=max_correlation_state,
            ignore_logsource=ignore_logsource,
        )
    except (SigmaError, NotImplementedError, ValueError) as e:
        if verbose:
            echo_traceback(e)
        raise click.ClickException("Error while preparing rules for matching: " + escape_control_chars(e))

    writer = MatchWriter(output, output_format, color=None if output_format == "text" else False)
    event_count = 0
    rule_counts: Counter[int] = Counter()
    rules_by_id: dict[int, SigmaRuleBase] = {}
    try:
        with matcher:
            for path in events:
                for event in read_events(path, event_format, options):
                    event_count += 1
                    for m in matcher.match(event):
                        writer.write(m)
                        rule_counts[id(m.rule)] += 1
                        rules_by_id[id(m.rule)] = m.rule
    except EventReaderError as e:
        raise click.ClickException(escape_control_chars(e))
    finally:
        writer.close()

    if not quiet:
        print_summary(event_count, rule_counts, rules_by_id)

    if fail_on_match and writer.count > 0:
        ctx.exit(1)


def print_summary(
    event_count: int, rule_counts: Counter[int], rules_by_id: dict[int, SigmaRuleBase]
) -> None:
    total = sum(rule_counts.values())
    click.echo(
        f"{event_count} event{'s' if event_count != 1 else ''} processed, "
        f"{total} match{'es' if total != 1 else ''} of {len(rule_counts)} rule{'s' if len(rule_counts) != 1 else ''}.",
        err=True,
    )
    if rule_counts:
        table = PrettyTable(["Rule", "Level", "Matches"])
        table.align["Rule"] = "l"
        table.align["Matches"] = "r"
        for rule_id, count in rule_counts.most_common():
            rule = rules_by_id[rule_id]
            table.add_row(
                [
                    escape_control_chars(rule_display_name(rule)),
                    str(rule.level) if rule.level is not None else "-",
                    count,
                ]
            )
        click.echo(table.get_string(), err=True)
