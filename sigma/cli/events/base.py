"""
Common building blocks of the event readers used by ``sigma match``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Iterator

from sigma.matching import Event, EventLogSource


class EventReaderError(Exception):
    """Raised if an event source can't be read or contains an invalid record."""


@dataclass(frozen=True)
class AlternativeEventLogSource(EventLogSource):
    """
    Log source of an event that belongs to multiple Sigma log sources at once, e.g. a Sysmon
    registry event that is a ``registry_set`` as well as a ``registry_event`` and has the service
    ``sysmon``. The first alternative is also stored in the inherited attributes.
    """

    alternatives: tuple[EventLogSource, ...] = ()

    @classmethod
    def from_alternatives(
        cls, alternatives: Iterable[EventLogSource]
    ) -> "EventLogSource":
        alternatives = tuple(dict.fromkeys(alternatives))  # deduplicate, keep order
        if len(alternatives) == 0:
            return EventLogSource()
        if len(alternatives) == 1:
            return alternatives[0]
        first = alternatives[0]
        return cls(
            category=first.category,
            product=first.product,
            service=first.service,
            alternatives=alternatives,
        )

    def all(self) -> tuple[EventLogSource, ...]:
        return self.alternatives or (self,)


@dataclass
class SourcedEvent(Event):
    """Event that additionally records where it was read from."""

    source: str | None = None
    record: int | None = None


@dataclass
class ReaderOptions:
    """Options that control how events are parsed."""

    logsource: EventLogSource | None = None  # fixed log source given on the command line
    timestamp_field: str | None = None
    flatten: bool = True
    encoding: str = "utf-8"
    skip_invalid: bool = False
    warn: Callable[[str], None] = field(default=lambda message: None)


# Field names that are checked in this order if no timestamp field was given explicitly.
TIMESTAMP_FIELDS = (
    "@timestamp",
    "timestamp",
    "Timestamp",
    "TimeCreated",
    "TimeCreated_SystemTime",
    "Event.System.TimeCreated.#attributes.SystemTime",
    "UtcTime",
    "EventTime",
    "eventTime",
    "time",
    "_time",
    "date",
    "datetime",
    "ts",
)


def parse_timestamp(value: Any) -> datetime | None:
    """
    Parse a timestamp from ISO 8601 strings or UNIX epoch numbers (seconds or milliseconds).
    Timestamps without time zone are treated as UTC. Returns None if the value can't be parsed.
    """
    result: datetime | None = None
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, bool):
        return None
    elif isinstance(value, (int, float)):
        try:
            # Values beyond the year 5138 in seconds are most likely milliseconds.
            seconds = value / 1000 if abs(value) > 1e11 else value
            result = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        s = value.strip()
        if s.endswith(" UTC"):
            s = s[:-4]
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        try:
            result = datetime.fromisoformat(s)
        except ValueError:
            try:
                return parse_timestamp(float(s))
            except ValueError:
                return None
    if result is None:
        return None
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result


class TimestampResolver:
    """
    Determines event timestamps from the configured or a well-known field. Falls back to the
    current time (with a single warning per source) if no timestamp can be determined.
    """

    def __init__(self, options: ReaderOptions, source: str):
        self.field = options.timestamp_field
        self.warn = options.warn
        self.source = source
        self.warned = False
        self.fallback: datetime | None = None

    def __call__(self, data: dict[str, Any]) -> datetime:
        if self.field is not None:
            candidates: Iterable[str] = (self.field,)
        else:
            candidates = TIMESTAMP_FIELDS
        for name in candidates:
            if name in data:
                ts = parse_timestamp(data[name])
                if ts is not None:
                    return ts
        if not self.warned:
            self.warned = True
            if self.field is not None:
                reason = f"timestamp field '{self.field}' is missing or can't be parsed"
            else:
                reason = "no timestamp field found"
            self.warn(
                f"{self.source}: {reason} in some events, using the current time instead. "
                "Correlation rules may produce wrong results. Use --timestamp-field to select the field."
            )
        if self.fallback is None:
            self.fallback = datetime.now(timezone.utc)
        return self.fallback


def flatten(data: dict[str, Any], separator: str = ".") -> dict[str, Any]:
    """
    Flatten nested dicts into one level with keys joined by *separator*, e.g.
    ``{"process": {"name": "cmd.exe"}}`` becomes ``{"process.name": "cmd.exe"}``. Lists are kept.
    """
    result: dict[str, Any] = {}

    def _walk(obj: dict[str, Any], prefix: str) -> None:
        for key, value in obj.items():
            name = f"{prefix}{separator}{key}" if prefix else str(key)
            if isinstance(value, dict) and value:
                _walk(value, name)
            else:
                result[name] = value

    _walk(data, "")
    return result


def make_event(
    data: dict[str, Any],
    options: ReaderOptions,
    timestamps: TimestampResolver,
    default_logsource: EventLogSource,
    source: str,
    record: int,
    raw: str | None = None,
) -> SourcedEvent:
    if options.flatten:
        data = flatten(data)
    return SourcedEvent(
        timestamp=timestamps(data),
        logsource=options.logsource or default_logsource,
        data=data,
        raw=raw,
        source=source,
        record=record,
    )


EventIterator = Iterator[SourcedEvent]
