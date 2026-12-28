import json
import pathlib
import click
from prettytable import PrettyTable
from sigma.exceptions import SigmaError
from sigma.processing.resolver import SigmaPipelineNotFoundError
from sigma.cli.convert import pipeline_resolver, resolve_pipelines
from sigma.cli.rules import check_rule_errors, escape_control_chars, load_rules
from sigma.cli.pysigma import build_sigma_policy
from sigma.analyze.attack import score_functions, calculate_attack_scores
from sigma.analyze.fields import extract_fields_from_collection
from sigma.analyze.stats import (
    create_logsourcestats,
    format_row,
    template_stat_detail,
)
from sigma.rule import SigmaLevel, SigmaStatus
from sigma.plugins import InstalledSigmaPlugins
from sigma.conversion.base import Backend


@click.group(name="analyze", help="Analyze Sigma rule sets")
def analyze_group():
    pass


def load_checked_rules(input, file_pattern):
    """
    Load rules and stop on errors. Errors are reported with control characters escaped instead of
    leaving the command with a traceback that contains text from the rule files.
    """
    try:
        rules = load_rules(input, file_pattern)
    except SigmaError as e:
        raise click.ClickException(
            "Error while loading rules: " + escape_control_chars(e)
        )
    check_rule_errors(rules)
    return rules


def svg_output_path(output) -> pathlib.Path:
    """Derive the SVG path from the JSON output path of ``sigma analyze attack``."""
    name = getattr(output, "name", None)
    if not name or str(name) == "-" or str(name).startswith("<"):
        raise click.UsageError(
            "--svg requires the JSON output to be written to a file, not to standard output."
        )
    json_path = pathlib.Path(name)
    svg_path = json_path.with_suffix(".svg")
    if svg_path == json_path:
        raise click.UsageError(
            "--svg would overwrite the JSON output. Choose an output path without a .svg suffix."
        )
    return svg_path


@analyze_group.command(
    name="attack",
    help="Create MITRE™️ ATT&CK heatmaps from Sigma rule set. Score functions are: "
    + ", ".join(
        (f"{definition[1]} ({func})" for func, definition in score_functions.items())
    ),
)
@click.option(
    "--file-pattern",
    "-P",
    default="*.yml",
    show_default=True,
    help="Pattern for file names to be included in recursion into directories.",
)
@click.option(
    "--min-level",
    "-L",
    default="INFORMATIONAL",
    help="The minimum level of the rule to be included.",
)
@click.option(
    "--min-status",
    "-T",
    default="UNSUPPORTED",
    help="The minimum status of the rule to be included.",
)
@click.option(
    "--subtechniques/--no-subtechniques",
    "-s/-S",
    default=True,
)
@click.option(
    "--max-color",
    "-c",
    default="#ff0000",
    show_default=True,
    help="Color used for maximum score.",
)
@click.option(
    "--min-color",
    "-C",
    default="#ffffff00",
    show_default=True,
    help="Color used for zero score.",
)
@click.option(
    "--max-score",
    "-m",
    type=int,
    default=None,
    help="Set fixed maximum score. All scores above are rendered as maximum. Increases color scale resolution for scores below.",
)
@click.option(
    "--min-score",
    "-M",
    type=int,
    default="0",
    show_default=True,
    help="Minimum score. All scores below are not explicitly colored.",
)
@click.option(
    "--svg",
    is_flag=True,
    default=False,
    help="Also write the heatmap as an SVG file next to the JSON output (same path with a "
    ".svg suffix). Requires the optional 'mitreattack-python' package "
    "(pip install sigma-cli[svg]).",
)
@click.option(
    "--attack-data",
    type=click.Path(exists=True, dir_okay=False, path_type=pathlib.Path),
    default=None,
    help="Local MITRE ATT&CK STIX bundle used to render the SVG. Downloaded and cached on "
    "first use if omitted. Requires --svg.",
)
@click.argument(
    "function",
    type=click.Choice(score_functions.keys()),
)
@click.argument(
    "output",
    type=click.File("w"),
)
@click.argument(
    "input",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
)
def analyze_attack(
    file_pattern,
    min_level,
    min_status,
    subtechniques,
    max_color,
    min_color,
    max_score,
    min_score,
    svg,
    attack_data,
    function,
    output,
    input,
):
    svg_path = svg_output_path(output) if svg else None
    if attack_data is not None and not svg:
        raise click.UsageError("--attack-data can only be used together with --svg.")
    try:
        min_sigmalevel = SigmaLevel[min_level.upper()]
    except:
        min_sigmalevel = SigmaLevel.INFORMATIONAL
    try:
        min_sigmastatus = SigmaStatus[min_status.upper()]
    except:
        min_sigmastatus = SigmaStatus.UNSUPPORTED
    from sigma.data.mitre_attack import (
        mitre_attack_techniques_tactics_mapping,
        mitre_attack_version,
    )

    rules = load_checked_rules(input, file_pattern)
    score_function = score_functions[function][0]
    scores = calculate_attack_scores(
        rules,
        score_function,
        not subtechniques,
        min_sigmalevel=min_sigmalevel,
        min_sigmastatus=min_sigmastatus,
    )
    layer_techniques = [
        {
            "techniqueID": technique,
            "tactic": tactic,
            "score": score,
            "color": "",
            "comment": "",
            "enabled": True,
            "metadata": [],
            "links": [],
            "showSubtechniques": False,
        }
        for technique, score in scores.items()
        for tactic in mitre_attack_techniques_tactics_mapping.get(technique, [])
    ]
    layer = {
        "name": "Sigma Analytics Coverage",
        "versions": {
            "attack": mitre_attack_version,
            "navigator": "4.8.1",
            "layer": "4.4",
        },
        "domain": "enterprise-attack",
        "description": f"Sigma coverage heatmap generated by Sigma CLI with score function {function}",
        "gradient": {
            "colors": [
                min_color,
                max_color,
            ],
            "minValue": min_score,
            "maxValue": max_score
            if max_score is not None
            else (max(scores.values()) if scores else 0),
        },
        "techniques": layer_techniques,
    }
    json.dump(layer, output, indent=2)

    if svg_path is not None:
        from sigma.analyze.attack_svg import AttackSvgError, render_attack_svg

        try:
            render_attack_svg(
                layer,
                svg_path,
                attack_data=attack_data,
                on_download=lambda url: click.echo(
                    f"Downloading MITRE ATT&CK data from {url} ...", err=True
                ),
            )
        except AttackSvgError as e:
            raise click.ClickException(escape_control_chars(e))


@analyze_group.command(name="logsource", help="Create stats about logsources.")
@click.option(
    "--file-pattern",
    "-P",
    default="*.yml",
    show_default=True,
    help="Pattern for file names to be included in recursion into directories.",
)
@click.option(
    "--sort-by",
    "-k",
    type=click.Choice(["Logsource", *template_stat_detail]),
    default="Overall",
    show_default=True,
    help="Sort by column.",
)
@click.argument(
    "output",
    type=click.File("w"),
)
@click.argument(
    "input",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
)
def analyze_logsource(
    file_pattern,
    sort_by,
    output,
    input,
):
    rules = load_checked_rules(input, file_pattern)
    stats = create_logsourcestats(rules)

    # Extract column header
    headers = ["Logsource", *template_stat_detail]

    # Prepare rows
    rows = [
        [escape_control_chars(key)] + list(value.values())
        for key, value in stats.items()
    ]
    sort_index = headers.index(sort_by)
    rows.sort(key=lambda x: x[sort_index], reverse=True)

    # Determine col width
    column_widths = [
        max(len(str(item)) for item in column) for column in zip(*([headers] + rows))
    ]

    # Print table
    print("-+-".join("-" * width for width in column_widths), file=output)
    print(format_row(headers, column_widths), file=output)
    print("-+-".join("-" * width for width in column_widths), file=output)
    for row in rows:
        print(format_row(row, column_widths), file=output)


@analyze_group.command(
    name="fields",
    help="Extract field names from Sigma rules for a given target backend and processing pipeline(s).",
)
@click.option(
    "--file-pattern",
    "-P",
    default="*.yml",
    show_default=True,
    help="Pattern for file names to be included in recursion into directories.",
)
@click.option(
    "--target",
    "-t",
    type=str,
    required=True,
    help="Target backend to use for field name escaping and quoting.",
)
@click.option(
    "--pipeline",
    "-p",
    multiple=True,
    help="Specify processing pipelines as identifiers ("
    + click.style("sigma list pipelines", bold=True, fg="green")
    + ") or YAML files or directories",
)
@click.option(
    "--pipeline-check/--disable-pipeline-check",
    default=True,
    help="Verify if a pipeline is used that is intended for another backend.",
)
@click.option(
    "--group/--no-group",
    default=False,
    help="Group fields by logsource.",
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
@click.argument(
    "input",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
)
def analyze_fields(
    file_pattern,
    target,
    pipeline,
    pipeline_check,
    group,
    enable_template_vars,
    template_vars_path,
    input,
):
    """Extract field names from Sigma rule sets.

    This command extracts and outputs all unique field names present in the given
    Sigma rule collection, formatted for the specified target backend.
    """
    # Load plugins and get available backends
    plugins = InstalledSigmaPlugins.autodiscover()
    backends = plugins.backends

    if target not in backends:
        available_targets = ", ".join(sorted(backends.keys()))
        raise click.ClickException(
            f"Unknown target '{target}'. Available targets are: {available_targets}"
        )

    # Load rules
    rules = load_checked_rules(input, file_pattern)

    # Resolve pipelines
    try:
        policy = build_sigma_policy(
            None, None, enable_template_vars, template_vars_path, False
        )
        processing_pipeline = resolve_pipelines(
            pipeline, target if pipeline_check else None, policy
        )
    except SigmaPipelineNotFoundError as e:
        raise click.UsageError(
            f"The pipeline '{escape_control_chars(e.spec)}' was not found.\n"
            + "List all installed processing pipelines with: "
            + click.style(f"sigma list pipelines {target}", bold=True, fg="green")
            + "\n"
            "List pipeline plugins for installation with: "
            + click.style(
                f"sigma plugin list --plugin-type pipeline", bold=True, fg="green"
            )
            + "\n"
            + "Pipelines not listed here are treated as file names."
        )
    except SigmaError as e:
        raise click.UsageError(
            f"Error while loading processing pipeline: {escape_control_chars(e)}"
        )

    # Initialize backend
    backend_class = backends[target]
    try:
        backend: Backend = backend_class(
            processing_pipeline=processing_pipeline,
            collect_errors=True,
        )
    except Exception as e:
        raise click.ClickException(
            f"Failed to initialize backend '{target}': {escape_control_chars(e)}"
        )

    # Extract fields
    all_fields, errors = extract_fields_from_collection(rules, backend, group)

    # Handle errors
    if errors:
        click.echo("Warnings during field extraction:", err=True)
        for error in errors:
            click.echo(f"* {escape_control_chars(error)}", err=True)

    if group:
        table = PrettyTable()
        table.field_names = ["Logsource", "Fields"]
        table.align["Logsource"] = "r"
        table.align["Fields"] = "l"
        for logsource, fields in sorted(all_fields.items()):
            table.add_row(
                [
                    escape_control_chars(logsource),
                    "\n".join(escape_control_chars(field) for field in sorted(fields)),
                ]
            )
        click.echo(table)
    else:
        # Output fields sorted
        click.echo(
            "\n".join(escape_control_chars(field) for field in sorted(all_fields))
        )
