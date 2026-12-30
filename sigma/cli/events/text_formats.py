"""
Readers for text-based event formats: JSON Lines, JSON and CSV.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import IO, Any

from sigma.matching import EventLogSource

from sigma.cli.events.base import (
    EventIterator,
    EventReaderError,
    ReaderOptions,
    TimestampResolver,
    make_event,
)


def _invalid(options: ReaderOptions, message: str) -> None:
    if options.skip_invalid:
        options.warn(message + " - skipped.")
    else:
        raise EventReaderError(message)


def read_jsonl(stream: IO[str], source: str, options: ReaderOptions) -> EventIterator:
    """Read one JSON object per line (JSON Lines/NDJSON). Empty lines are ignored."""
    timestamps = TimestampResolver(options, source)
    for line_number, line in enumerate(stream, start=1):
        line = line.rstrip("\r\n")
        if line.strip() == "":
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as e:
            _invalid(options, f"{source}:{line_number}: invalid JSON: {e}")
            continue
        if not isinstance(data, dict):
            _invalid(options, f"{source}:{line_number}: JSON value is not an object")
            continue
        yield make_event(data, options, timestamps, EventLogSource(), source, line_number, line)


def read_json(stream: IO[str], source: str, options: ReaderOptions) -> EventIterator:
    """
    Read a JSON document that contains a single event object or an array of event objects. Files that
    turn out to contain JSON Lines are read as such.
    """
    content = stream.read()
    try:
        document = json.loads(content)
    except json.JSONDecodeError as e:
        if e.msg == "Extra data":  # more than one JSON value: JSON Lines
            # Not splitlines(): JSON strings may contain U+2028, U+2029 or U+0085.
            yield from read_jsonl(io.StringIO(content, newline=""), source, options)
            return
        raise EventReaderError(f"{source}: invalid JSON: {e}")

    if isinstance(document, dict):
        document = [document]
    elif not isinstance(document, list):
        raise EventReaderError(f"{source}: JSON document must be an object or an array of objects")

    timestamps = TimestampResolver(options, source)
    for index, data in enumerate(document, start=1):
        if not isinstance(data, dict):
            _invalid(options, f"{source}: array item {index} is not an object")
            continue
        yield make_event(data, options, timestamps, EventLogSource(), source, index)


_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)")


def _convert_csv_value(value: Any) -> Any:
    """
    CSV has no types. Convert integers, as Sigma number values (e.g. EventID: 4688) are only matched
    against numbers. Only canonical integers are converted (no leading zeros or signs other than
    '-'), so string comparisons of the converted values stay the same.
    """
    if isinstance(value, str) and _INTEGER.fullmatch(value):
        return int(value)
    return value


def read_csv(stream: IO[str], source: str, options: ReaderOptions) -> EventIterator:
    """Read CSV with a header line that contains the field names."""
    reader = csv.DictReader(stream)
    if reader.fieldnames is None:
        return
    timestamps = TimestampResolver(options, source)
    try:
        for row in reader:
            record = reader.line_num
            if None in row:  # more values than header columns
                _invalid(options, f"{source}:{record}: row has more values than the header")
                continue
            data = {
                key: _convert_csv_value(value)
                for key, value in row.items()
                if value is not None  # fewer values than header columns
            }
            yield make_event(data, options, timestamps, EventLogSource(), source, record)
    except csv.Error as e:
        raise EventReaderError(f"{source}:{reader.line_num}: invalid CSV: {e}")
