from typing import List
import click
from sigma.plugins import (
    SigmaPluginDirectory,
    SigmaPluginType,
    SigmaPluginState,
    SigmaPlugin,
)
from sigma.exceptions import SigmaPluginNotFoundError
from prettytable import PrettyTable
from textwrap import fill

from sigma.cli.pysigma import check_pysigma as check_pysigma_command, pip_safe_path
from sigma.cli.rules import escape_control_chars as esc

# Display values for the result of SigmaPlugin.is_compatible(). None is returned if the compatibility
# can't be determined, e.g. for plugins that are not installed from PyPI.
COMPATIBILITY_STATE = {
    True: "yes",
    False: "no",
    None: "unknown",
}


@click.group(
    name="plugin",
    help="pySigma plugin management (backends, processing pipelines and validators).",
)
def plugin_group():
    pass


@plugin_group.command(name="list", help="List installable plugins.")
@click.option(
    "--plugin-type",
    "-t",
    type=click.Choice([str(item) for item in SigmaPluginType], case_sensitive=False),
    help="Display only plugins of given type.",
)
@click.option(
    "--plugin-state",
    "-s",
    type=click.Choice([str(item) for item in SigmaPluginState], case_sensitive=False),
    help="Display only plugins with given state.",
)
@click.option(
    "--compatible",
    "-c",
    is_flag=True,
    help="Show only plugins that are compatible with the installed pySigma version.",
)
@click.argument("search", default="")
def list_plugins(plugin_type: str, plugin_state: str, compatible: bool, search: str):
    plugins = SigmaPluginDirectory.default_plugin_directory()

    get_plugins_args = dict()
    if plugin_type:
        get_plugins_args["plugin_types"] = {SigmaPluginType[plugin_type.upper()]}
    if plugin_state:
        get_plugins_args["plugin_states"] = {SigmaPluginState[plugin_state.upper()]}
    norm_search = search.lower()

    table = PrettyTable()
    table.field_names = ("Identifier", "Type", "State", "Description", "Compatible?", "Capabilities")
    table.add_rows(
        [
            (
                esc(plugin.id),
                esc(plugin.type),
                esc(plugin.state),
                fill(esc(plugin.description), width=60),
                COMPATIBILITY_STATE[plugin.is_compatible()],
                len(plugin.capabilities),
            )
            for plugin in plugins.get_plugins(
                compatible_only=compatible, **get_plugins_args
            )
            if norm_search in plugin.id.lower()
            or norm_search in plugin.description.lower()
        ]
    )
    table.align = "l"
    click.echo(table.get_string())


def get_plugin(uuid: bool, plugin_identifier: str) -> SigmaPlugin:
    plugins = SigmaPluginDirectory.default_plugin_directory()
    try:
        if uuid:
            return plugins.get_plugin_by_uuid(plugin_identifier)
        else:
            return plugins.get_plugin_by_id(plugin_identifier)
    except SigmaPluginNotFoundError as e:
        raise click.exceptions.ClickException(esc(e))


# Display plugin details
@plugin_group.command(name="show", help="Show details about plugin.")
@click.option("--uuid", "-u", is_flag=True, help="Show plugin by UUID.")
@click.argument("plugin-identifier")
def show_plugin(uuid: bool, plugin_identifier: str):
    plugin = get_plugin(uuid, plugin_identifier)
    table = PrettyTable()
    table.field_names = ("Property", "Value")
    table.add_rows(
        [
            ("Identifier", esc(plugin.id)),
            ("UUID", esc(plugin.uuid)),
            ("Type", esc(plugin.type)),
            ("State", esc(plugin.state)),
            ("Package", esc(plugin.package)),
            ("Description", fill(esc(plugin.description), width=60)),
            ("Compatible?", COMPATIBILITY_STATE[plugin.is_compatible()]),
            ("Capabilities", "\n".join(esc(capability) for capability in plugin.capabilities)),
            ("Project URL", esc(plugin.project_url)),
            ("Report Issue URL", esc(plugin.report_issue_url)),
        ]
    )
    table.align = "l"
    click.echo(table.get_string())


@plugin_group.command(name="install", help="Install plugin by identifier or UUID.")
@click.option("--uuid", "-u", is_flag=True, help="Install plugin by UUID.")
@click.option(
    "--compatibility-check/--force-install",
    "-c/-f",
    default=True,
    help="Enable or disable plugin compatibility check.",
)
@click.option(
    "--check-pysigma/--no-check-pysigma",
    "-l/-L",
    default=True,
    help="Check after plugin installation if pySigma version is still matching the CLI requirement.",
)
@click.argument("plugin-identifiers", nargs=-1)
def install_plugin(
    uuid: bool, compatibility_check: bool, check_pysigma: bool, plugin_identifiers: List[str]
):
    # Resolve and check all plugins before installing any of them, so an incompatible plugin
    # doesn't leave the plugins given before it installed.
    plugins = [
        (plugin_identifier, get_plugin(uuid, plugin_identifier))
        for plugin_identifier in plugin_identifiers
    ]
    if compatibility_check:
        compatibility = [
            (plugin_identifier, plugin.is_compatible())
            for plugin_identifier, plugin in plugins
        ]
        problems = [
            message + ", ".join(f"'{esc(plugin_identifier)}'" for plugin_identifier in identifiers)
            for message, identifiers in (
                (
                    "Plugin not compatible with installed pySigma version: ",
                    [identifier for identifier, state in compatibility if state is False],
                ),
                (
                    "Plugin compatibility with installed pySigma version can't be determined: ",
                    [identifier for identifier, state in compatibility if state is None],
                ),
            )
            if identifiers
        ]
        if problems:
            raise click.exceptions.ClickException(
                "! ".join(problems)
                + "! No plugin was installed. "
                + click.style("Use '--force-install' or its shortcut '-f' to install anyway.", fg="green")
            )

    with pip_safe_path():
        for plugin_identifier, plugin in plugins:
            plugin.install()
            click.echo(f"Successfully installed plugin '{esc(plugin_identifier)}'")

    if check_pysigma:
        check_pysigma_command()

@plugin_group.command(name="upgrade", help="Upgrade installed plugin.")
@click.option(
    "--compatibility-check/--no-compatibility-check",
    "-c/-C",
    default=True,
    help="Enable or disable plugin compatibility check.",
)
@click.option(
    "--check-pysigma/--no-check-pysigma",
    "-l/-L",
    default=True,
    help="Check after plugin upgrade if pySigma version is still matching the CLI requirement.",
)
def upgrade_plugin(compatibility_check: bool, check_pysigma: bool):
    plugins_dir = SigmaPluginDirectory.default_plugin_directory()
    with pip_safe_path():
        for plugin_id in plugins_dir.plugins:
            plugin = plugins_dir.get_plugin_by_uuid(uuid=plugin_id)
            if plugin.is_installed():
                if not compatibility_check:
                    plugin.upgrade()
                    click.echo(f"Successfully upgraded plugin '{esc(plugin.id)}'")
                    continue

                compatible = plugin.is_compatible()
                if compatible:
                    # Install the newest release that is compatible with the installed pySigma version
                    # instead of an unpinned upgrade to the newest release, which might require
                    # another pySigma version.
                    plugin.install()
                    click.echo(f"Successfully upgraded plugin '{esc(plugin.id)}'")
                elif compatible is None:
                    click.echo(
                        f"Compatibility of plugin '{esc(plugin.id)}' with installed pySigma version "
                        "can't be determined, use '--no-compatibility-check' to upgrade anyway"
                    )
                else:
                    click.echo(
                        f"Plugin '{esc(plugin.id)}' not compatible with installed pySigma version"
                    )

    if check_pysigma:
        check_pysigma_command()


@plugin_group.command(name="uninstall", help="Uninstall plugin by identifier or UUID.")
@click.option("--uuid", "-u", is_flag=True, help="Uninstall plugin by UUID.")
@click.argument("plugin-identifiers", nargs=-1)
def uninstall_plugin(uuid: bool, plugin_identifiers: List[str]):
    with pip_safe_path():
        for plugin_identifier in plugin_identifiers:
            plugin = get_plugin(uuid, plugin_identifier)
            plugin.uninstall()
            click.echo(f"Successfully uninstalled plugin '{esc(plugin_identifier)}'")


# Report issue in plugin by opening the issue reporting URL in the default browser
@plugin_group.command(
    name="report-issue",
    help="Report issue in plugin by opening the issue reporting URL in the default browser.",
)
@click.option("--uuid", "-u", is_flag=True, help="Report issue in plugin by UUID.")
@click.argument("plugin-identifier")
def report_issue(uuid: bool, plugin_identifier: str):
    plugin = get_plugin(uuid, plugin_identifier)
    if plugin.report_issue_url:
        click.launch(plugin.report_issue_url)
    else:
        raise click.exceptions.ClickException(
            "Plugin does not have an issue reporting URL!"
        )
