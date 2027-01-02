import importlib.metadata
import subprocess
import sys
import os
from datetime import datetime
import click
from packaging.specifiers import SpecifierSet
from prettytable import PrettyTable
import dataclasses
from contextlib import contextmanager
import sigma.policy as _sigma_policy_module
from sigma.policy import SigmaPolicy, default_policy
from sigma.policy.profiles import SafePolicy, TrustedPolicy
from sigma.policy.regex_engine import PythonRegexEngine, RE2RegexEngine
from sigma.cli.rules import escape_control_chars


@contextmanager
def pip_safe_path():
    """Keep the current working directory off the module search path of pip child processes.

    pip is run as ``python -m pip``, which puts the current working directory first on the
    module search path of the child interpreter. A pip.py or a module pip imports that happens
    to lie in the directory sigma is run from would be loaded instead of the installed one.
    PYTHONSAFEPATH is inherited by the child processes and disables this.
    """
    previous = os.environ.get("PYTHONSAFEPATH")
    os.environ["PYTHONSAFEPATH"] = "1"
    try:
        yield
    finally:
        if previous is None:
            del os.environ["PYTHONSAFEPATH"]
        else:
            os.environ["PYTHONSAFEPATH"] = previous


def get_cache_datasets():
    from sigma.data import mitre_attack, mitre_d3fend

    return [
        {
            'key': 'mitre_attack',
            'name': 'MITRE ATT&CK',
            'module': mitre_attack,
            'cache_key': 'mitre_attack_data_default',
            'version_key': 'mitre_attack_version',
            'trigger_attr': 'mitre_attack_techniques_tactics_mapping'
        },
        {
            'key': 'mitre_d3fend',
            'name': 'MITRE D3FEND',
            'module': mitre_d3fend,
            'cache_key': 'mitre_d3fend_data_default',
            'version_key': 'mitre_d3fend_version',
            'trigger_attr': 'mitre_d3fend_techniques'
        }
    ]


def parse_dataset_url_overrides(urls, datasets):
    dataset_names = {dataset['key'] for dataset in datasets}
    overrides = {}

    for url_override in urls:
        dataset_name, separator, dataset_url = url_override.partition(":")
        if not separator or not dataset_name or not dataset_url:
            raise click.BadParameter(
                "must use the format dataset:url",
                param_hint="--url",
            )

        if dataset_name not in dataset_names:
            raise click.BadParameter(
                f"unknown dataset '{dataset_name}'. Available datasets: {', '.join(sorted(dataset_names))}",
                param_hint="--url",
            )

        overrides[dataset_name] = dataset_url

    return overrides

def get_pysigma_requirement():
    requires = importlib.metadata.requires("sigma-cli")
    return [
        r
        for r in requires
        if r.startswith("pysigma ")
        ][0]

def check_pysigma_version():
    """Check if the installed version of pysigma is compatible with the version required by sigma-cli."""
    requires_pysgima = get_pysigma_requirement()
    version_specifier = SpecifierSet(requires_pysgima.split(" ")[1][1:-1])
    return importlib.metadata.version("pysigma") in version_specifier


class PolicyLimitType(click.ParamType):
    """Positive integer or ``none`` (disables the limit)."""

    name = "integer|none"

    def convert(self, value, param, ctx):
        if isinstance(value, str) and value.strip().lower() in ("none", "unlimited"):
            return UNLIMITED
        try:
            number = int(value)
        except (TypeError, ValueError):
            self.fail(f"{value!r} is not a positive integer or 'none'.", param, ctx)
        if number <= 0:
            self.fail(f"{value!r} is not a positive integer or 'none'.", param, ctx)
        return number


UNLIMITED = "none"

# SigmaPolicy limit field -> description
POLICY_LIMIT_DESCRIPTIONS = {
    "max_rule_elements": "Maximum number of detection items and values a detection item transformation may grow a rule to.",
    "max_rule_string_length": "Maximum total length of the string values a detection item transformation may grow a rule to.",
    "max_collection_expansion": "Maximum number of nodes that the global and repeat collection actions may add to a collection.",
    "max_condition_nodes": "Maximum number of condition tree nodes that multiple references to detections may add to a rule.",
    "max_condition_depth": "Maximum nesting depth of the condition of a rule or correlation rule.",
    "max_correlation_query_length": "Maximum total length of the queries referenced by a correlation rule.",
    "max_modifier_growth": "Maximum number of characters that the modifiers of a detection item may add to its values.",
    "max_query_size": "Maximum length of a query produced by a query postprocessing item.",
    "max_output_size": "Maximum length of the output produced by a finalizer.",
    "max_regex_program_size": "Maximum total size of the large regular expressions in a collection of rules.",
    "max_yaml_depth": "Maximum nesting depth of a YAML document.",
    "max_alias_expansion": "Maximum number of nodes that the aliases of a YAML document may add to it.",
    "alias_expansion_chars_per_node": "Number of characters of a string that count as one more node for --max-alias-expansion. Smaller values are stricter.",
    "max_placeholder_expansions": "Maximum number of values created by replacing the placeholders of one value.",
    "max_windash_dashes": "Maximum number of dashes in one value that the windash modifier expands.",
    "max_json_indent": "Maximum indentation of the json finalizer.",
    "max_format_spec_number": "Maximum width and precision of format specifications in simple templates and query expressions.",
    "max_external_response_size": "Maximum number of bytes that a pipeline loads from an HTTP endpoint or a command.",
}

# Older supported pySigma versions don't have all limits. Only those of the installed version are offered.
POLICY_LIMIT_OPTIONS = {
    name: description
    for name, description in POLICY_LIMIT_DESCRIPTIONS.items()
    if name in SigmaPolicy.limit_fields
}


def policy_limit_options(func):
    """Add one option per pySigma policy limit to a command. The values are passed to the command as
    keyword arguments named like the SigmaPolicy fields and have to be handed over to build_sigma_policy."""
    for name, description in reversed(POLICY_LIMIT_OPTIONS.items()):
        func = click.option(
            "--" + name.replace("_", "-"),
            name,
            type=PolicyLimitType(),
            default=None,
            metavar="INTEGER|none",
            help=f"{description} Use 'none' to disable the limit. Defaults to the limit of the policy.",
        )(func)
    return func


def build_sigma_policy(
    policy_profile: "str | None",
    regex_engine: "str | None",
    enable_template_vars: bool,
    template_vars_path,
    allow_external_sources: bool,
    limits: "dict | None" = None,
) -> SigmaPolicy:
    base = {"safe": SafePolicy, "trusted": TrustedPolicy}.get(policy_profile, default_policy)
    overrides: dict = {}
    if regex_engine == "re2":
        overrides["regex_engine"] = RE2RegexEngine()
    elif regex_engine == "python":
        overrides["regex_engine"] = PythonRegexEngine()
    if enable_template_vars:
        overrides["allow_template_vars"] = True
    if template_vars_path:
        overrides["vars_allowed_paths"] = tuple(str(p) for p in template_vars_path)
    if allow_external_sources:
        overrides["allow_external_sources"] = True
    for name, value in (limits or {}).items():
        if name not in POLICY_LIMIT_OPTIONS:
            raise ValueError(f"Unknown policy limit {name}")
        if value is not None:
            overrides[name] = None if value == UNLIMITED else value
    policy = dataclasses.replace(base, **overrides) if overrides else base
    # Global fallback for load_ruleset() which has no policy parameter
    _sigma_policy_module.default_policy = policy
    return policy


@click.group(
    name="pysigma",
    help="pySigma library management commands."
)
def pysigma_group():
    pass

@pysigma_group.command(
    name="check-version",
    help="Check if the installed version of pysigma is compatible with the version required by sigma-cli."
)
@click.option(
    "--quiet/--no-quiet",
    "-q/-Q",
    default=False,
    help="Suppress output if check passes.",
)
def check_version_command(quiet):
    check_pysigma(quiet)

def check_pysigma(quiet=False):
    """Check the version of pySigma against the required version of sigma-cli and reinstall on user prompt if
    necessary."""
    if check_pysigma_version():
        if not quiet:
            click.echo(click.style("pySigma version is compatible with sigma-cli", fg="green"))
    else:
        click.echo(click.style("The currently installed pySigma version is not compatible with sigma-cli!", fg="red"))
        click.echo(click.style("Installed pySigma version: ", fg="yellow") + click.style(importlib.metadata.version("pysigma"), bold=True, fg="yellow"))
        click.echo(click.style("Required pySigma version: ", fg="yellow") + click.style(get_pysigma_requirement(), bold=True, fg="yellow"))
        click.echo("Usually the reason for this is that a backend with a different required pySigma version was installed.")
        click.echo("Because pySigma development aims to keep the API stable, it is likely that the backend is still working with the pySigma version required by sigma-cli.")
        click.echo("You have now two options:")
        click.echo("✅ Reinstall pySigma to match the pySigma version required by the CLI. This can break the functionality of the backend!")
        click.echo("❌ Ignore this warning and continue using the CLI. This can lead to unexpected behaviour or break other plugins that rely on current features.")
        if click.confirm("Do you want to reinstall pySigma now?"):
            with pip_safe_path():
                subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "install",
                        "--quiet",
                        "--upgrade",
                        "--force-reinstall",
                        get_pysigma_requirement(),
                    ]
                )
            click.echo("pySigma successfully reinstalled")
        else:
            click.echo("Incompatible pySigma version was keeped. You can rerun the check with: " + click.style("sigma pysigma check-version", fg="green"))


@pysigma_group.command(
    name="list-cache",
    help="List cached data versions and timestamps."
)
def list_cache_command():
    """List the cached versions of pySigma data and their timestamps."""
    try:
        datasets = get_cache_datasets()
        
        table = PrettyTable()
        table.field_names = ["Dataset", "Version", "Cached Date"]
        table.align = "l"
        
        for dataset in datasets:
            cache = dataset['module']._get_cache()
            
            # Check if cache directory exists and has the key
            if not os.path.exists(cache.directory) or dataset['cache_key'] not in cache:
                table.add_row([dataset['name'], "Not cached", "-"])
            else:
                # Get cached data without triggering download
                data = cache.get(dataset['cache_key'], read=True)
                version = data.get(dataset['version_key'], 'Unknown')
                
                # Get timestamp from cache files
                cache_files = [f for f in os.listdir(cache.directory) if not f.startswith('.')]
                if cache_files:
                    newest_mtime = max(os.path.getmtime(os.path.join(cache.directory, f)) for f in cache_files)
                    timestamp = datetime.fromtimestamp(newest_mtime).strftime("%Y-%m-%d %H:%M:%S")
                else:
                    timestamp = "Unknown"
                
                table.add_row([dataset['name'], version, timestamp])
        
        click.echo(table)
        
    except ImportError:
        click.echo(click.style("Error: Unable to import pySigma data modules.", fg="red"))
        click.echo("Make sure pySigma is installed correctly.")
    except Exception as e:
        click.echo(click.style(f"Error accessing cache: {escape_control_chars(e)}", fg="red"))


@pysigma_group.command(
    name="clear-cache",
    help="Delete all cached data."
)
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    help="Skip confirmation prompt.",
)
def clear_cache_command(yes):
    """Delete the cached data for all datasets."""
    try:
        datasets = get_cache_datasets()
        
        # Check what's cached
        cached_datasets = []
        total_size = 0
        total_entries = 0
        
        for dataset in datasets:
            cache = dataset['module']._get_cache()
            if os.path.exists(cache.directory):
                keys = list(cache.iterkeys())
                if keys:
                    size = cache.volume()
                    cached_datasets.append({
                        'name': dataset['name'],
                        'entries': len(keys),
                        'size': size
                    })
                    total_entries += len(keys)
                    total_size += size
        
        if not cached_datasets:
            click.echo(click.style("No cached data found. Nothing to clear.", fg="yellow"))
            return
        
        # Confirm deletion
        if not yes:
            for cached in cached_datasets:
                click.echo(f"{cached['name']}: {cached['entries']} entries, {cached['size']} bytes")
            click.echo(f"Total: {total_entries} entries, {total_size} bytes")
            if not click.confirm(click.style("Are you sure you want to clear all cached data?", fg="yellow")):
                click.echo("Cache clearing cancelled.")
                return
        
        # Clear all caches
        cleared_count = 0
        for dataset in datasets:
            cache = dataset['module']._get_cache()
            if os.path.exists(cache.directory):
                keys = list(cache.iterkeys())
                if keys:
                    dataset['module'].clear_cache()
                    cleared_count += 1
        
        click.echo(click.style(f"✓ Cache cleared successfully for {cleared_count} dataset(s).", fg="green"))
        click.echo(f"Removed {total_entries} cache entries ({total_size} bytes)")
        
    except ImportError:
        click.echo(click.style("Error: Unable to import pySigma data modules.", fg="red"))
        click.echo("Make sure pySigma is installed correctly.")
    except Exception as e:
        click.echo(click.style(f"Error clearing cache: {escape_control_chars(e)}", fg="red"))


@pysigma_group.command(
    name="update-cache",
    help="Update cache by clearing and re-caching data."
)
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    help="Skip confirmation prompt.",
)
@click.option(
    "--url",
    "urls",
    multiple=True,
    help="Override a dataset source in the format dataset:url.",
)
def update_cache_command(yes, urls):
    """Update the cache by deleting it and re-caching data for all datasets."""
    try:
        datasets = get_cache_datasets()
        url_overrides = parse_dataset_url_overrides(urls, datasets)

        for dataset in datasets:
            dataset_url = url_overrides.get(dataset['key'])
            if dataset_url is not None:
                dataset['module'].set_url(dataset_url)
        
        # Get current cache info
        cached_datasets = []
        total_size = 0
        total_entries = 0
        
        for dataset in datasets:
            cache = dataset['module']._get_cache()
            if os.path.exists(cache.directory):
                keys = list(cache.iterkeys())
                if keys:
                    size = cache.volume()
                    cached_datasets.append({
                        'name': dataset['name'],
                        'entries': len(keys),
                        'size': size
                    })
                    total_entries += len(keys)
                    total_size += size
        
        # Confirm update
        if not yes:
            if cached_datasets:
                click.echo("Current cache:")
                for cached in cached_datasets:
                    click.echo(f"  {cached['name']}: {cached['entries']} entries, {cached['size']} bytes")
                click.echo(f"Total: {total_entries} entries, {total_size} bytes")
            else:
                click.echo("No cached data found (will download fresh data)")
            
            if not click.confirm(click.style("Update cache by clearing and re-downloading data?", fg="yellow")):
                click.echo("Cache update cancelled.")
                return
        
        # Clear and update each dataset
        updated_count = 0
        new_total_size = 0
        new_total_entries = 0
        
        for dataset in datasets:
            click.echo(f"Updating {dataset['name']}...")
            
            # Clear cache
            dataset['module'].clear_cache()
            
            # Trigger re-caching by accessing data
            _ = getattr(dataset['module'], dataset['trigger_attr'])
            
            # Get new cache info
            cache = dataset['module']._get_cache()
            new_keys = list(cache.iterkeys())
            new_size = cache.volume()
            
            click.echo(click.style(f"  ✓ {dataset['name']} cached: {len(new_keys)} entries, {new_size} bytes", fg="green"))
            
            updated_count += 1
            new_total_entries += len(new_keys)
            new_total_size += new_size
        
        click.echo()
        click.echo(click.style(f"✓ Cache updated successfully for {updated_count} dataset(s).", fg="green"))
        click.echo(f"Total: {new_total_entries} entries, {new_total_size} bytes")
        
    except ImportError:
        click.echo(click.style("Error: Unable to import pySigma data modules.", fg="red"))
        click.echo("Make sure pySigma is installed correctly.")
    except click.ClickException:
        raise
    except Exception as e:
        click.echo(click.style(f"Error updating cache: {escape_control_chars(e)}", fg="red"))