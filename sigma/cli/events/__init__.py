"""
Event readers for ``sigma match``. Each reader converts a log source into pySigma matching events.
"""

from __future__ import annotations

import io
import pathlib
import sys
from typing import IO, Callable

from sigma.cli.events.base import (
    AlternativeEventLogSource,
    EventIterator,
    EventReaderError,
    ReaderOptions,
    SourcedEvent,
)
from sigma.cli.events.evtx import read_evtx
from sigma.cli.events.text_formats import read_csv, read_json, read_jsonl

Reader = Callable[[IO, str, ReaderOptions], EventIterator]

# format name -> (reader, binary input)
readers: dict[str, tuple[Reader, bool]] = {
    "jsonl": (read_jsonl, False),
    "json": (read_json, False),
    "csv": (read_csv, False),
    "evtx": (read_evtx, True),
}

format_descriptions = {
    "jsonl": "JSON Lines/NDJSON: one JSON object per line",
    "json": "JSON object or array of objects",
    "csv": "CSV with header line",
    "evtx": "Windows event log file (requires the optional evtx package)",
}

extension_formats = {
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".json": "json",
    ".csv": "csv",
    ".evtx": "evtx",
}


def detect_format(path: pathlib.Path) -> str:
    """Determine the event format from the file extension. Defaults to JSON Lines."""
    return extension_formats.get(path.suffix.lower(), "jsonl")


def read_events(
    path: pathlib.Path, format: str | None, options: ReaderOptions
) -> EventIterator:
    """Read events from *path* ('-' for standard input) in the given or detected format."""
    is_stdin = path == pathlib.Path("-")
    if format is None:
        format = "jsonl" if is_stdin else detect_format(path)
    reader, binary = readers[format]
    source = "<stdin>" if is_stdin else str(path)

    if is_stdin:
        if binary:
            yield from reader(sys.stdin.buffer, source, options)
        else:
            stream = io.TextIOWrapper(
                sys.stdin.buffer, encoding=options.encoding, newline=""
            )
            try:
                yield from reader(stream, source, options)
            finally:
                stream.detach()
    elif binary:
        if path.is_dir():
            raise EventReaderError(f"{source}: is a directory")
        yield from reader(str(path), source, options)
    else:
        try:
            with open(path, "r", encoding=options.encoding, newline="") as stream:
                yield from reader(stream, source, options)
        except (OSError, UnicodeDecodeError) as e:
            raise EventReaderError(f"{source}: can't read file: {e}")


__all__ = [
    "AlternativeEventLogSource",
    "EventReaderError",
    "ReaderOptions",
    "SourcedEvent",
    "detect_format",
    "format_descriptions",
    "read_events",
    "readers",
]
