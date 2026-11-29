"""
Reader for Windows event log files (EVTX). Parsing is done with the optional dependency ``evtx``
(pyevtx-rs), installable with ``pip install sigma-cli[evtx]``.
"""

from __future__ import annotations

import io
import json
from collections import defaultdict
from itertools import product
from typing import IO, Any

from sigma.matching import EventLogSource
from sigma.pipelines.common import windows_logsource_mapping

from sigma.cli.events.base import (
    AlternativeEventLogSource,
    EventIterator,
    EventReaderError,
    ReaderOptions,
    SourcedEvent,
    parse_timestamp,
    TimestampResolver,
)

EVTX_INSTALL_HINT = (
    "Reading EVTX files requires the optional 'evtx' package. Install it with "
    "'pip install sigma-cli[evtx]' or 'pipx inject sigma-cli evtx'."
)


def _build_channel_services() -> dict[str, tuple[str, ...]]:
    """Invert pySigma's mapping of Sigma services to event log channels."""
    result: dict[str, list[str]] = defaultdict(list)
    for service, channels in windows_logsource_mapping.items():
        if isinstance(channels, str):
            channels = [channels]
        for channel in channels:
            result[channel.lower()].append(service)
    return {channel: tuple(services) for channel, services in result.items()}


channel_services = _build_channel_services()

# Sysmon event ID -> Sigma log source categories
sysmon_categories: dict[int, tuple[str, ...]] = {
    1: ("process_creation",),
    2: ("file_change",),
    3: ("network_connection",),
    4: ("sysmon_status",),
    5: ("process_termination",),
    6: ("driver_load",),
    7: ("image_load",),
    8: ("create_remote_thread",),
    9: ("raw_access_thread",),
    10: ("process_access",),
    11: ("file_event",),
    12: ("registry_event",),  # registry_add/registry_delete are determined by EventType
    13: ("registry_set", "registry_event"),
    14: ("registry_rename", "registry_event"),
    15: ("create_stream_hash",),
    16: ("sysmon_status",),
    17: ("pipe_created",),
    18: ("pipe_created",),
    19: ("wmi_event",),
    20: ("wmi_event",),
    21: ("wmi_event",),
    22: ("dns_query",),
    23: ("file_delete",),
    24: ("clipboard_capture",),
    25: ("process_tampering",),
    26: ("file_delete_detected",),
    27: ("file_block_executable",),
    28: ("file_block_shredding",),
    29: ("file_executable_detected",),
    255: ("sysmon_error",),
}

# (channel, event ID) -> Sigma log source categories for PowerShell logs
powershell_categories: dict[tuple[str, int], tuple[str, ...]] = {
    ("microsoft-windows-powershell/operational", 4103): ("ps_module",),
    ("microsoft-windows-powershell/operational", 4104): ("ps_script",),
    ("powershellcore/operational", 4103): ("ps_module",),
    ("powershellcore/operational", 4104): ("ps_script",),
    ("windows powershell", 400): ("ps_classic_start",),
    ("windows powershell", 600): ("ps_classic_provider_start",),
    ("windows powershell", 800): ("ps_classic_script",),
}


def windows_logsource(data: dict[str, Any]) -> EventLogSource:
    """
    Derive the Sigma log source(s) of a flattened Windows event from its channel and event ID.
    """
    channel = str(data.get("Channel", "")).lower()
    event_id = data.get("EventID")
    services: tuple[str | None, ...] = channel_services.get(channel, ()) or (None,)

    categories: tuple[str | None, ...] = ()
    if channel == "microsoft-windows-sysmon/operational" and isinstance(event_id, int):
        categories = sysmon_categories.get(event_id, ())
        if event_id == 12:
            event_type = str(data.get("EventType", "")).lower()
            if event_type == "createkey":
                categories = ("registry_add",) + categories
            elif event_type in ("deletekey", "deletevalue"):
                categories = ("registry_delete",) + categories
    elif isinstance(event_id, int):
        categories = powershell_categories.get((channel, event_id), ())
    categories = categories or (None,)

    return AlternativeEventLogSource.from_alternatives(
        EventLogSource(category=category, product="windows", service=service)
        for category, service in product(categories, services)
    )


def _scalar(value: Any) -> Any:
    """Reduce XML text nodes and value lists to plain values."""
    if isinstance(value, dict):
        if "#text" in value:
            return _scalar(value["#text"])
        return value
    if isinstance(value, list):
        values = [_scalar(item) for item in value]
        if all(not isinstance(item, (dict, list)) for item in values):
            return "\n".join("" if item is None else str(item) for item in values)
        return values
    return value


def _flatten_xml(obj: dict[str, Any], prefix: str, result: dict[str, Any]) -> None:
    """
    Flatten the JSON representation of EVTX XML into field names as used by Sigma rules:
    attributes and child elements are joined with '_' (e.g. Provider_Name), text nodes become the
    value of their element and namespace declarations are dropped. Existing fields are not
    overwritten.
    """
    for key, value in obj.items():
        if key == "#attributes" and isinstance(value, dict):
            for attribute, attribute_value in value.items():
                if attribute == "xmlns" or attribute.startswith("xmlns:"):
                    continue
                result.setdefault(f"{prefix}_{attribute}" if prefix else attribute, attribute_value)
        elif key == "#text":
            if prefix:
                result.setdefault(prefix, _scalar(value))
        else:
            name = f"{prefix}_{key}" if prefix else key
            if isinstance(value, dict):
                if "#text" in value:
                    result.setdefault(name, _scalar(value["#text"]))
                _flatten_xml(
                    {k: v for k, v in value.items() if k != "#text"}, name, result
                )
            else:
                result.setdefault(name, _scalar(value))


def flatten_evtx_record(record: dict[str, Any]) -> dict[str, Any]:
    """
    Convert an EVTX record (JSON output of pyevtx-rs) into a flat field dict. The fields of the
    System element come first, followed by the EventData and UserData fields without prefix.
    """
    event = record.get("Event", record)
    result: dict[str, Any] = {}
    system = event.get("System")
    if isinstance(system, dict):
        _flatten_xml(system, "", result)

    event_data = event.get("EventData")
    if isinstance(event_data, dict):
        _flatten_xml(event_data, "", result)
    elif event_data is not None:
        result.setdefault("EventData", _scalar(event_data))

    user_data = event.get("UserData")
    if isinstance(user_data, dict):
        # UserData contains a single provider-specific root element whose children are the fields.
        for root in user_data.values():
            if isinstance(root, dict):
                _flatten_xml(root, "", result)
            else:
                result.setdefault("UserData", _scalar(root))
    return result


def read_evtx(stream: IO[bytes] | str, source: str, options: ReaderOptions) -> EventIterator:
    try:
        from evtx import PyEvtxParser
    except ImportError:
        raise EventReaderError(EVTX_INSTALL_HINT)

    if not isinstance(stream, str) and not stream.seekable():
        stream = io.BytesIO(stream.read())
    try:
        parser = PyEvtxParser(stream, skip_errors=options.skip_invalid)
    except (OSError, RuntimeError) as e:
        raise EventReaderError(f"{source}: can't open EVTX file: {e}")

    timestamps = TimestampResolver(options, source)
    records = parser.records_json()
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except (OSError, RuntimeError) as e:
            raise EventReaderError(f"{source}: invalid EVTX record: {e}")
        record_id = record.get("event_record_id")
        try:
            data = flatten_evtx_record(json.loads(record["data"]))
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            if options.skip_invalid:
                options.warn(f"{source}: record {record_id}: can't parse record: {e} - skipped.")
                continue
            raise EventReaderError(f"{source}: record {record_id}: can't parse record: {e}")

        if options.timestamp_field is None and "TimeCreated_SystemTime" in data:
            timestamp = parse_timestamp(data["TimeCreated_SystemTime"]) or timestamps(data)
        else:
            timestamp = timestamps(data)

        yield SourcedEvent(
            timestamp=timestamp,
            logsource=options.logsource or windows_logsource(data),
            data=data,
            source=source,
            record=record_id,
        )
