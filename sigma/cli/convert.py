import json
import hashlib
import os
import pathlib
import re
import textwrap
import traceback
from typing import Optional, Sequence

import click

from sigma.cli.rules import escape_control_chars, load_rules, check_rule_errors
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.conversion.base import Backend
from sigma.exceptions import (
    SigmaConversionError,
    SigmaError,
    SigmaPipelineNotAllowedForBackendError,
    SigmaPipelineNotFoundError,
)
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.resolver import ProcessingPipelineResolver
from sigma.cli.pysigma import build_sigma_policy

plugins = InstalledSigmaPlugins.autodiscover()
backends = plugins.backends
pipelines = plugins.pipelines
pipeline_resolver = plugins.get_pipeline_resolver()
pipeline_list = list(pipeline_resolver.pipelines.keys())


class PolicyPipelineResolver(ProcessingPipelineResolver):
    """
    Pipeline resolver that parses pipeline files with a Sigma policy.

    pySigma checks the template vars settings (allow_template_vars, vars_allowed_paths) while the
    template postprocessing items are constructed, which happens when the pipeline YAML is parsed.
    Attaching the policy to the resolved pipeline afterwards is too late: the vars file has already
    been executed. The policy therefore has to be passed to ProcessingPipeline.from_yaml.
    """

    policy = None

    def resolve_pipeline(self, spec: str, target: Optional[str] = None) -> ProcessingPipeline:
        if spec in self.pipelines:
            return super().resolve_pipeline(spec, target)
        try:
            with open(spec, "r") as f:
                resolved_pipeline = ProcessingPipeline.from_yaml(
                    f.read(), source_path=spec, policy=self.policy
                )
        except OSError:
            raise SigmaPipelineNotFoundError(spec)
        if target is not None and not (
            len(resolved_pipeline.allowed_backends) == 0
            or target in resolved_pipeline.allowed_backends
        ):
            raise SigmaPipelineNotAllowedForBackendError(spec, target)
        return resolved_pipeline


def resolve_pipelines(pipeline_specs, target, policy) -> ProcessingPipeline:
    """Resolve pipeline names and files into one pipeline, loading files under *policy*."""
    resolver = PolicyPipelineResolver(pipelines=pipeline_resolver.pipelines)
    resolver.policy = policy
    resolved = resolver.resolve(list(pipeline_specs), target)
    resolved.policy = policy
    return resolved


def echo_traceback(e: BaseException):
    """Print the traceback of an exception to stderr with control characters escaped."""
    click.echo(escape_control_chars("".join(traceback.format_exception(e))), err=True, nl=False)


class KeyValueParamType(click.ParamType):
    """
    key=value type for backend-specific options.
    """

    name = "key-value"

    def convert(self, value, param, ctx):
        if not isinstance(value, str):
            self.fail(f"Value must be a string with format key=value", param, ctx)
        try:
            k, v = value.split("=", 1)
        except ValueError:
            self.fail(f"Value '{value}' has not format key=value", param, ctx)

        try:
            return {k: int(v)}
        except ValueError:
            return {k: v}


class ChoiceWithPluginHint(click.Choice):
    """Custom base class that shows a command line for listing the appropriate plugins if user tries to use an unknown
    backend or pipeline."""

    def __init__(
        self, choices: Sequence[str], plugin_type: str, case_sensitive: bool = True
    ) -> None:
        self.plugin_type = plugin_type
        super().__init__(choices, case_sensitive)

    def fail(self, message: str, param, ctx):
        return super().fail(
            message
            + " - run "
            + click.style(
                f"sigma plugin list --plugin-type {self.plugin_type}",
                bold=True,
                fg="green",
            )
            + " for a list of available plugins.",
            param,
            ctx,
        )


def render_output_filename(template: str, rule_source_path: pathlib.Path, base_dir: pathlib.Path, index: int = None) -> pathlib.Path:
    """
    Render output filename template with available variables.
    
    Args:
        template: Template string with variables {path}, {stem}, {index}
        rule_source_path: Path to the source rule file
        base_dir: Base directory to calculate relative path from
        index: Query index for rules that generate multiple queries (optional)
    
    Returns:
        Path object for the output file
    """
    # Calculate relative path from base directory
    try:
        relative_path = rule_source_path.relative_to(base_dir)
    except ValueError:
        # If rule_source_path is not relative to base_dir, use the rule path without its anchor
        # (root/drive) and without '.'/'..' components, so it stays below the output directory.
        parts = rule_source_path.parts[1:] if rule_source_path.anchor else rule_source_path.parts
        relative_path = pathlib.Path(*(p for p in parts if p not in (".", "..")))

    # Get parent directory path (without filename)
    if relative_path.parent != pathlib.Path("."):
        path_component = str(relative_path.parent)
    else:
        path_component = ""
    
    # Get filename stem (without extension)
    stem = rule_source_path.stem
    
    # Render template
    rendered = template.format(
        path=path_component,
        stem=stem,
        index=index if index is not None else ""
    )
    
    # Clean up any double slashes or empty path components
    rendered = rendered.replace("//", "/").strip("/")

    return pathlib.Path(rendered)


def safe_filename(name: str) -> str:
    """
    Turn an arbitrary string (e.g. a rule title) into a single, harmless path component.
    Path separators and other special characters are replaced, so the result can't
    traverse directories.
    """
    safe = re.sub(r"[^\w\-. ]", "_", name).strip()
    if safe in ("", ".", ".."):
        safe = "rule_" + hashlib.sha256(name.encode()).hexdigest()[:16]
    return safe


def contained_output_path(output_dir: pathlib.Path, relative_path: pathlib.Path) -> pathlib.Path:
    """
    Join a rendered output filename to the output directory and make sure the result
    stays inside it. Raises click.ClickException otherwise.
    """
    if (
        relative_path.anchor
        or ".." in relative_path.parts
        or relative_path in (pathlib.Path(""), pathlib.Path("."))
    ):
        raise click.ClickException(
            f"Refusing to write output file '{escape_control_chars(relative_path)}': the path is not "
            f"inside the output directory '{escape_control_chars(output_dir)}'."
        )
    return output_dir / relative_path


def write_separate_files(
    rule_collection: SigmaCollection,
    backend: Backend,
    output_dir: pathlib.Path,
    filename_template: str,
    format: str,
    correlation_method: str,
    encoding: str,
    json_indent: int,
    base_dir: pathlib.Path,
):
    """
    Convert rules and write each to a separate file.

    The whole collection is converted with backend.convert() so that rule references
    (e.g. of correlation rules) are resolved. Afterwards, the finalized conversion result
    of each rule that is meant to be output is written to its own file. The per-condition
    callback of backend.convert() is not used for this, because it is invoked before the
    query is finalized for the output format and before query postprocessing of the
    processing pipeline, and it is also invoked for rules that are not output (e.g. base
    rules of correlation rules).

    Args:
        rule_collection: Collection of Sigma rules to convert
        backend: Backend instance for conversion
        output_dir: Directory to write output files
        filename_template: Template for output filenames
        format: Output format
        correlation_method: Correlation method
        encoding: Output encoding
        json_indent: JSON indentation
        base_dir: Base directory to calculate relative paths from
    """
    output_dir = pathlib.Path(output_dir)
    
    # Track number of files written and conversion results per rule
    files_written = 0
    rule_results = {}  # Maps id() of the rule object to list of (result, rule) tuples

    # Convert rule by rule (mirroring Backend.convert) so that one failing rule neither
    # aborts the conversion of the remaining rules nor gets silently ignored. Each
    # successful conversion stores the finalized result on the rule, collected below.
    failed_rules = []
    backend.init_processing_pipeline(format)
    rule_collection.resolve_rule_references()
    for rule in rule_collection.rules:
        try:
            if isinstance(rule, SigmaCorrelationRule):
                backend.convert_correlation_rule(rule, format, correlation_method)
            else:
                backend.convert_rule(rule, format)
        except (SigmaError, NotImplementedError) as e:
            failed_rules.append((rule, e))
            click.echo(
                f"Error: Failed to convert rule {escape_control_chars(rule.source or rule.title)}: "
                f"{escape_control_chars(e)}",
                err=True,
            )

    # Collect the finalized conversion results of all rules that are output
    for rule in rule_collection.get_output_rules():
        try:
            results = rule.get_conversion_result()
        except SigmaConversionError:
            # Rule was not converted (conversion failed or was aborted)
            continue

        # Group results by rule object: ids and titles are not guaranteed to be unique (e.g. two
        # rules without id sharing a title) and would merge the results of different rules.
        results = [(result, rule) for result in results if result is not None]
        if results:
            rule_results[id(rule)] = results

    # Determine the output file of each result. Several results can share a file name, e.g. the
    # queries of a rule with multiple conditions or of multiple rules contained in one YAML file
    # if the template doesn't contain {index}.
    outputs = {}  # Maps normalized output path to list of (output_path, result, rule) tuples
    for results in rule_results.values():
        # Get the rule from the first result
        _, rule = results[0]

        # Get rule source path
        if rule.source and hasattr(rule.source, 'path'):
            rule_source_path = pathlib.Path(rule.source.path)
        else:
            # If no source path, use rule ID or title as filename. The title is rule content
            # and must not be able to introduce directory components.
            rule_source_path = pathlib.Path(safe_filename(str(rule.id or rule.title)) + ".yml")

        # Multiple results get a sequential index (1, 2, 3...) instead of the condition index
        # because conditions that produce no query leave gaps. We want consistent, predictable
        # filenames.
        for file_idx, (result, _) in enumerate(results, start=1):
            index = file_idx if len(results) > 1 else None
            if not isinstance(result, (str, bytes, dict)):
                click.echo(f"Warning: Backend returned unexpected format '{type(result).__name__}' for rule '{escape_control_chars(rule.title)}' result {file_idx}/{len(results)} (source: {escape_control_chars(rule.source)}). Expected str, bytes, or dict. This result will not be written to file.", err=True)
                continue
            output_path = contained_output_path(
                output_dir, render_output_filename(filename_template, rule_source_path, base_dir, index)
            )
            outputs.setdefault(os.path.normcase(os.path.abspath(output_path)), []).append(
                (output_path, result, rule)
            )

    def to_bytes(result):
        if isinstance(result, str):
            return bytes(result, encoding)
        elif isinstance(result, bytes):
            return result
        else:
            return bytes(json.dumps(result, indent=json_indent), encoding)

    # Write each output file once. Results of the same source file are joined like in single
    # file output, results of different source files (or binary results) collide: only the
    # first one is written, the others are reported and not silently overwritten.
    collisions = 0
    for items in outputs.values():
        output_path, first_result, first_rule = items[0]
        joined, colliding = [items[0]], []
        for item in items[1:]:
            _, result, rule = item
            if (
                str(rule.source) != str(first_rule.source)
                or isinstance(result, bytes)
                or isinstance(first_result, bytes)
            ):
                colliding.append(item)
            else:
                joined.append(item)
        if colliding:
            collisions += len(colliding)
            click.echo(
                f"Error: Output file '{escape_control_chars(output_path)}' is already used for rule "
                f"'{escape_control_chars(first_rule.title)}' (source: {escape_control_chars(first_rule.source)}). Not written: "
                + ", ".join(
                    f"rule '{escape_control_chars(rule.title)}' (source: {escape_control_chars(rule.source)})"
                    for _, _, rule in colliding
                ),
                err=True,
            )

        separator = "\n" if all(isinstance(result, dict) for _, result, _ in joined) else "\n\n"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(
            bytes(separator, encoding).join(to_bytes(result) for _, result, _ in joined)
        )
        files_written += 1

    click.echo(f"Wrote {files_written} file(s) to {output_dir}", err=True)

    if collisions:
        raise click.ClickException(
            f"{collisions} result(s) not written because their output file names collide. "
            "Use {path} and/or {index} in --output-filename-template to get distinct file names."
        )
    if failed_rules:
        raise click.ClickException(
            f"{len(failed_rules)} rule(s) failed to convert, see errors above."
        )


@click.command()
@click.option(
    "--target",
    "-t",
    type=ChoiceWithPluginHint(backends.keys(), "backend"),
    required=True,
    help="Target query language ("
    + click.style("sigma list targets", bold=True, fg="green")
    + ")",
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
    "--without-pipeline",
    is_flag=True,
    default=False,
    help="Proceed with conversion without processing pipeline, even if it is mandatory for the target.",
)
@click.option(
    "--pipeline-check/--disable-pipeline-check",
    default=True,
    help="Verify if a pipeline is used that is intended for another backend.",
)
@click.option(
    "--format",
    "-f",
    default="default",
    show_default=True,
    help="Select backend output format",
)
@click.option(
    "--correlation-method",
    "-c",
    help="Select method for generation of correlation queries. If not given the default method of the backend is used."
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
    help="Pattern for file names to be included in recursion into directories.",
)
@click.option(
    "--skip-unsupported/--fail-unsupported",
    "-s/",
    default=False,
    help="Skip conversion of rules that can't be handled by the backend",
)
@click.option(
    "--output",
    "-o",
    type=click.File("wb"),
    default="-",
    show_default=True,
    help="Write result to specified file. '-' writes to standard output. Mutually exclusive with --output-dir.",
)
@click.option(
    "--output-dir",
    "-od",
    type=click.Path(path_type=pathlib.Path),
    default=None,
    help="Write individual converted rules to separate files in this directory. Mutually exclusive with --output.",
)
@click.option(
    "--output-filename-template",
    "-ot",
    type=str,
    default="{stem}.txt",
    show_default=True,
    help="Template for output filenames when using --output-dir. "
    "Available variables: {path} (relative source path), {stem} (filename without extension), "
    "{index} (query index for rules that generate multiple queries). "
    "Example: '{path}/{stem}-{index}.txt' or 'converted/{stem}.esql'",
)
@click.option(
    "--encoding",
    "-e",
    type=str,
    default="utf-8",
    show_default=True,
    help="Output encoding for string backend outputs. This is ignored for backends that return binary output.",
)
@click.option(
    "--json-indent",
    "-j",
    type=int,
    default=None,
    help="Pretty-print and indent JSON output with given indentation width per level.",
)
@click.option(
    "--backend-option",
    "-O",
    type=KeyValueParamType(),
    multiple=True,
    help="Backend-specific options provided as key=value pair.",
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
@click.argument(
    "input",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, allow_dash=True, path_type=pathlib.Path),
)
@click.option(
    "--verbose",
    required=False,
    is_flag=True,
    default=False,
    type=click.BOOL,
    help="Verbose output.",
)
def convert(
    target,
    pipeline,
    without_pipeline,
    pipeline_check,
    format,
    correlation_method,
    filter,
    skip_unsupported,
    output,
    output_dir,
    output_filename_template,
    encoding,
    json_indent,
    backend_option,
    policy_profile,
    regex_engine,
    allow_external_sources,
    enable_template_vars,
    template_vars_path,
    input,
    file_pattern,
    verbose,
):
    """
    Convert Sigma rules into queries. INPUT can be multiple files or directories. This command automatically recurses
    into directories and converts all files matching the pattern in --file-pattern.
    """

    # Validate mutually exclusive options
    if output_dir is not None and hasattr(output, 'name') and output.name != "<stdout>":
        raise click.UsageError(
            "--output/-o and --output-dir/-od are mutually exclusive. Use --output for single file output or --output-dir for separate file outputs."
        )

    # Check if pipeline is required
    if backends[target].requires_pipeline and pipeline == () and not without_pipeline:
        raise click.UsageError(
            textwrap.dedent(
                f"""
        Processing pipeline required by backend! Define a custom pipeline or choose a predefined one.

        Get all available pipelines for {target} with:
        """
                + click.style(f"sigma list pipelines {target}", bold=True, fg="green")
                + """

        If you never heard about processing pipelines you should get familiar with them
        (https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html).
        If you know what you're doing add --without-pipeline to your command line to suppress this error.
        """
            )
        )

    # Merge backend options: multiple occurences of a key result in array of values
    backend_options = dict()
    for option in backend_option:
        for k, v in option.items():
            backend_options.setdefault(k, list()).append(v)
    backend_options = {
        k: (v[0] if len(v) == 1 else v)  # if there's only one item, return it.
        for k, v in backend_options.items()
    }

    policy = build_sigma_policy(policy_profile, regex_engine, enable_template_vars, template_vars_path, allow_external_sources)

    # Initialize processing pipeline and backend
    backend_class = backends[target]
    try:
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
    except SigmaPipelineNotAllowedForBackendError as e:
        raise click.UsageError(
            textwrap.dedent(
                f"""
        The pipeline '{escape_control_chars(e.wrong_pipeline)}' is not intended to be used with the target {target}.
        You can list all pipelines that are intended to be used with this target with """
                + click.style(f"sigma list pipelines {target}", bold=True, fg="green")
                + """.
        If you know what you're doing and want to use this pipeline(s) in this conversion, disable this
        check with --disable-pipeline-check.
        """
            )
        )
    except SigmaError as e:
        raise click.UsageError(
            f"Error while loading processing pipeline: {escape_control_chars(e)}"
        )

    try:
        backend: Backend = backend_class(
            processing_pipeline=processing_pipeline,
            collect_errors=skip_unsupported,
            **backend_options,
        )
    except TypeError as e:
        param = str(e).split("'")[1]
        raise click.BadParameter(
            f"Parameter '{param}' is not supported by backend '{target}'.",
            param_hint="backend_option",
        )

    if format not in backends[target].formats.keys():
        raise click.BadParameter(
            f"Output format '{format}' is not supported by backend '{target}'. Run "
            + click.style(f"sigma list formats {target}", bold=True, fg="green")
            + " to list all available formats of the target.",
            param_hint="format",
        )
    
    if correlation_method is not None:
        correlation_methods = backend.correlation_methods
        if correlation_methods is None:
            raise click.BadParameter(
                f"Backend '{target}' does not support correlations but correlation method was provided on command line.",
                param_hint="correlation_method",
            )
        elif correlation_method not in correlation_methods.keys():
            raise click.BadParameter(
                f"Correlation method '{correlation_method}' is not supported by backend '{target}'. Run "
                + click.style(f"sigma list correlation-methods {target}", bold=True, fg="green")
                + " to list all available correlation methods of the target.",
                param_hint="correlation_method",
            )

    try:
        rule_collection = load_rules(input + filter, file_pattern, policy=policy)
        check_rule_errors(rule_collection)
        
        # Check if we should write to separate files
        if output_dir is not None:
            # Determine base directory for relative path calculation
            # Use the first input path as base directory
            base_dir = pathlib.Path.cwd()
            if input and input[0] != pathlib.Path("-"):
                first_input = pathlib.Path(input[0])
                if first_input.is_dir():
                    base_dir = first_input
                else:
                    base_dir = first_input.parent
            
            # Write separate files
            write_separate_files(
                rule_collection=rule_collection,
                backend=backend,
                output_dir=output_dir,
                filename_template=output_filename_template,
                format=format,
                correlation_method=correlation_method,
                encoding=encoding,
                json_indent=json_indent,
                base_dir=base_dir,
            )
        else:
            # Original behavior: convert entire collection and write to single output
            result = backend.convert(rule_collection, format, correlation_method)
            if output.isatty():
                # Queries can contain values from the rules. Show control characters in them
                # escaped on a terminal; files and pipes get the unchanged query.
                if isinstance(result, str):
                    result = escape_control_chars(result)
                elif isinstance(result, list):
                    result = [
                        escape_control_chars(item) if isinstance(item, str) else item
                        for item in result
                    ]
            if isinstance(result, str):  # String result
                click.echo(bytes(result + "\n", encoding), output, nl=False)
            elif isinstance(result, bytes):  # Bytes result: only allow to write it to file.
                if output.isatty():
                    raise click.UsageError(
                        "Backend returns binary output. Please provide output file with --output/-o."
                    )
                else:
                    click.echo(result, output)
            elif isinstance(result, list) and all(
                (  # List of strings Concatenate with newlines in between.
                    isinstance(item, str) for item in result
                )
            ):
                click.echo(
                    bytes("\n\n".join(result) + "\n", encoding), output, nl=False
                )
            elif isinstance(result, list) and all(
                (  # List of dicts: concatenate with newline and render each result als JSON.
                    isinstance(item, dict) for item in result
                )
            ):
                click.echo(
                    bytes(
                        "\n".join(
                            (json.dumps(item, indent=json_indent) for item in result)
                        )
                        + "\n",
                        encoding,
                    ),
                    output,
                    nl=False,
                )
            elif isinstance(result, dict):
                click.echo(
                    bytes(json.dumps(result, indent=json_indent) + "\n", encoding),
                    output,
                    nl=False,
                )
            else:
                raise click.ClickException(
                    f"Backend returned unexpected format {str(type(result))}"
                )
    except SigmaError as e:
        if verbose:
            click.echo('Error while converting')
            echo_traceback(e)
        raise click.ClickException("Error while converting: " + escape_control_chars(e))
    except NotImplementedError as e:
        if verbose:
            click.echo('Feature required for conversion of Sigma rule is not supported by backend')
            echo_traceback(e)
        raise click.ClickException("Feature required for conversion of Sigma rule is not supported by backend: " + escape_control_chars(e))

    if len(backend.errors) > 0:
        click.echo("\nIgnored errors:", err=True)
        for rule, error in backend.errors:
            click.echo(f"{escape_control_chars(rule.source)}: {escape_control_chars(error)}", err=True)
