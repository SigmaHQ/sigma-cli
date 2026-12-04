from __future__ import annotations

import re
import traceback
from pathlib import Path
from sys import stderr
from typing import TYPE_CHECKING
import click
import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaCollectionError

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy

# C0 controls except tab and newline, DEL and C1 controls. ESC (0x1b) and the single-byte
# CSI/OSC introducers (0x9b, 0x9d) start terminal escape sequences.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_NAMED_ESCAPES = {"\r": "\\r"}


def escape_control_chars(value) -> str:
    """
    Render a value for terminal output with control characters escaped, so text taken from rule
    files (values, field names, file names) cannot inject terminal escape sequences.
    """
    return _CONTROL_CHARS.sub(
        lambda m: _NAMED_ESCAPES.get(m.group(), f"\\x{ord(m.group()):02x}"), str(value)
    )


def echo_traceback(e: BaseException):
    """Print the traceback of an exception to stderr with control characters escaped."""
    click.echo(escape_control_chars("".join(traceback.format_exception(e))), err=True, nl=False)


def contained_rule_files(directory: Path, rule_paths) -> list[Path]:
    """
    Keep only the files found below *directory* that are regular files and stay inside it once
    symbolic links are resolved. Links that point elsewhere and special files (devices, FIFOs)
    are skipped with a notice, so loading a directory only reads files from that directory.
    """
    base = directory.resolve()
    contained = []
    for rule_path in rule_paths:
        if rule_path.is_file() and rule_path.resolve().is_relative_to(base):
            contained.append(rule_path)
        else:
            click.echo(
                f"Skipping {escape_control_chars(rule_path)}: "
                + f"not a regular file inside {escape_control_chars(directory)}",
                err=True,
            )
    return contained


def load_rules(input, file_pattern, policy: "SigmaPolicy | None" = None):
    """
    Load Sigma rules from files or stdin.
    """
    rule_collection = SigmaCollection([], [])

    try:
        for path in list(input):
            if path == Path("-"):
                rule_collection = SigmaCollection.merge(
                    [
                        rule_collection,
                        SigmaCollection.from_yaml(
                            click.get_text_stream("stdin"),
                            resolve_references=False,
                            policy=policy,
                        ),
                    ],
                    resolve_references=False,
                )
            else:
                rule_paths = SigmaCollection.resolve_paths(
                    [path],
                    recursion_pattern="**/" + file_pattern,
                )
                if Path(path).is_dir():
                    rule_paths = contained_rule_files(Path(path), rule_paths)
                with click.progressbar(
                    list(rule_paths), label="Parsing Sigma rules", file=stderr
                ) as progress_rule_paths:
                    rule_collection = SigmaCollection.merge(
                        [
                            rule_collection,
                            SigmaCollection.load_ruleset(
                                progress_rule_paths,
                                collect_errors=True,
                                resolve_references=False,
                            ),
                        ],
                        resolve_references=False,
                    )
    except yaml.YAMLError as e:
        # Report YAML syntax errors like other Sigma errors instead of crashing with a traceback.
        raise SigmaCollectionError(f"YAML syntax error: {e}") from e

    # Correlations can reference rules supplied by a later file, directory or stdin.
    rule_collection.resolve_rule_references()

    return rule_collection


def check_rule_errors(sigma_collection):
    """
    Check if the SigmaCollection contains errors and handle them.
    """
    if sigma_collection.errors:
        click.echo("Errors found in Sigma rules:", err=True)
        for error in sigma_collection.errors:
            click.echo(f"* {escape_control_chars(error)}", err=True)
        raise click.ClickException(
            "Errors found in Sigma rules. Please check the output above."
        )
