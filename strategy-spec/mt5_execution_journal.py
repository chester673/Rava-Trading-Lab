"""Fail-closed replay of the MT5 demo collector's append-only journal.

The journal is the durable source of truth. CSV request/fill files are exports
that can be regenerated from this replay result after an interrupted process.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


class MT5JournalError(ValueError):
    """Raised when journal history is incomplete, ambiguous, or inconsistent."""


MT5_JOURNAL_FIELDS = (
    "event_id", "event_type", "event_time_utc", "local_request_id",
    "client_tag", "order_id", "deal_id", "request_time_utc", "broker", "account_type",
    "account_mode", "symbol", "side", "role", "bid", "ask",
    "requested_volume_lots", "pip_size", "session", "volatility_regime",
    "fill_price", "fill_volume_lots", "deal_time_msc",
)

_TIMESTAMP_METADATA_FIELDS = (
    "server_utc_offset_seconds",
    "deal_time_utc",
    "deal_server_utc_offset_seconds",
    "deal_time_utc_status",
)

_V3_POSITION_FIELDS = (
    "position_id",
    "deal_reason",
    "deal_reason_code",
    "exit_local_request_id",
    "parent_local_request_id",
)

_REQUEST_FIELDS = (
    "request_time_utc", "broker", "account_type", "account_mode", "symbol",
    "side", "role", "bid", "ask", "volume_lots", "pip_size", "order_id",
    "session", "volatility_regime",
)


def _text(row: Mapping[str, Any], field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise MT5JournalError(f"{field} must be a non-empty journal field")
    return value.strip()


def _number(row: Mapping[str, Any], field: str, *, positive: bool = False) -> float:
    raw = _text(row, field)
    try:
        value = float(raw)
    except ValueError as exc:
        raise MT5JournalError(f"{field} must be numeric") from exc
    if not math.isfinite(value) or (positive and value <= 0):
        qualifier = "finite and positive" if positive else "finite"
        raise MT5JournalError(f"{field} must be {qualifier}")
    return value



def _canonical_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z", value
    ):
        raise MT5JournalError(f"{field} must be canonical UTC")
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in value else "%Y-%m-%dT%H:%M:%SZ"
    try:
        return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise MT5JournalError(f"{field} must be a valid UTC timestamp") from exc


def _canonical_utc_offset(value: Any, field: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:0|-[1-9][0-9]*|[1-9][0-9]*)", value
    ):
        raise MT5JournalError(f"{field} must be a canonical integer offset")
    offset = int(value, 10)
    if abs(offset) > 14 * 60 * 60:
        raise MT5JournalError(f"{field} is outside the supported UTC offset range")
    return offset


def _validate_event_shape(
    event: Mapping[str, Any], *, require_canonical_order: bool = False
) -> None:
    """Reject fields and value types outside the native MQL5 event contract."""
    allowed_fields = (
        set(MT5_JOURNAL_FIELDS) | set(_TIMESTAMP_METADATA_FIELDS)
        | set(_V3_POSITION_FIELDS) | {"state"}
    )
    unknown = [field for field in event if not isinstance(field, str) or field not in allowed_fields]
    if unknown:
        raise MT5JournalError("journal event contains unknown field(s)")
    for field, value in event.items():
        if not isinstance(value, str):
            raise MT5JournalError(f"{field} must be a string")
    v3_fields_present = [field for field in _V3_POSITION_FIELDS if field in event]
    if v3_fields_present and len(v3_fields_present) != len(_V3_POSITION_FIELDS):
        raise MT5JournalError("schema-v3 event must contain every position-lineage field")
    if require_canonical_order and list(event) != sorted(event):
        raise MT5JournalError("journal event fields are not in canonical key order")


def _validate_v2_timestamp_metadata(event: Mapping[str, Any]) -> None:
    missing = [field for field in _TIMESTAMP_METADATA_FIELDS if field not in event]
    if missing:
        raise MT5JournalError(
            "schema-v2 event missing timestamp metadata: " + ", ".join(missing)
        )
    for field in _TIMESTAMP_METADATA_FIELDS:
        if not isinstance(event[field], str):
            raise MT5JournalError(f"{field} must be a string")

    event_type = _text(event, "event_type")
    if event_type == "FILL_CAPTURED":
        event_type = "DEAL_RECORDED"
    request_offset = event["server_utc_offset_seconds"]
    deal_utc = event["deal_time_utc"]
    deal_offset = event["deal_server_utc_offset_seconds"]
    status = event["deal_time_utc_status"]

    if event_type == "REQUEST_PREPARED":
        _canonical_utc_offset(request_offset, "server_utc_offset_seconds")
        if deal_utc or deal_offset or status:
            raise MT5JournalError("REQUEST_PREPARED cannot contain deal timestamp metadata")
        return

    if event_type in ("DEAL_RECORDED", "POSITION_EXIT_RECORDED"):
        if request_offset:
            raise MT5JournalError("DEAL_RECORDED cannot contain request offset metadata")
        raw_msc = event.get("deal_time_msc")
        if not isinstance(raw_msc, str) or not re.fullmatch(
            r"(?:0|[1-9][0-9]*)", raw_msc
        ):
            raise MT5JournalError("deal_time_msc must be a canonical non-negative integer")
        milliseconds = int(raw_msc, 10)
        if status == "unknown":
            if deal_utc or deal_offset:
                raise MT5JournalError(
                    "unknown deal timestamp must not contain fabricated UTC metadata"
                )
            return
        if status != "observed":
            raise MT5JournalError("deal_time_utc_status must be observed or unknown")
        offset = _canonical_utc_offset(
            deal_offset, "deal_server_utc_offset_seconds"
        )
        observed_utc = _canonical_utc(deal_utc, "deal_time_utc")
        seconds, remainder = divmod(milliseconds, 1000)
        if "." in deal_utc and remainder == 0:
            raise MT5JournalError(
                "deal_time_utc must omit a zero millisecond fraction"
            )
        try:
            expected = (
                datetime.fromtimestamp(seconds, tz=timezone.utc)
                + timedelta(milliseconds=remainder)
                - timedelta(seconds=offset)
            )
        except (OverflowError, OSError, ValueError) as exc:
            raise MT5JournalError("deal_time_msc is outside the supported timestamp range") from exc
        timespec = "milliseconds" if remainder else "seconds"
        expected_text = expected.isoformat(timespec=timespec).replace("+00:00", "Z")
        if observed_utc.isoformat(timespec=timespec).replace("+00:00", "Z") != expected_text:
            raise MT5JournalError(
                "deal_time_utc does not match deal_time_msc and its observed server offset"
            )
        return

    if request_offset or deal_utc or deal_offset or status:
        raise MT5JournalError(
            f"{event_type} cannot contain request/deal timestamp metadata"
        )


def _validate_v3_event_metadata(event: Mapping[str, Any]) -> None:
    """Validate schema-v3 position lineage and event-specific timestamp fields."""
    missing = [field for field in _V3_POSITION_FIELDS if field not in event]
    if missing:
        raise MT5JournalError(
            "schema-v3 event missing position metadata: " + ", ".join(missing)
        )
    _validate_v2_timestamp_metadata(event)
    event_type = _text(event, "event_type")
    position_id = event["position_id"]
    reason = event["deal_reason"]
    reason_code = event["deal_reason_code"]
    exit_local_id = event["exit_local_request_id"]

    parent_local_id = event["parent_local_request_id"]

    if event_type == "DEAL_RECORDED":
        if (not re.fullmatch(r"[1-9][0-9]*", position_id) or
                not re.fullmatch(r"[1-9][0-9]*", _text(event, "order_id")) or
                not re.fullmatch(r"[1-9][0-9]*", _text(event, "deal_id"))):
            raise MT5JournalError(
                "entry deal requires positive canonical order, deal and position identifiers"
            )
        if reason or reason_code or exit_local_id or parent_local_id:
            raise MT5JournalError("entry deal cannot contain exit-only or parent metadata")
        return

    if event_type == "POSITION_EXIT_RECORDED":
        if (not re.fullmatch(r"[1-9][0-9]*", position_id) or
                not re.fullmatch(r"[1-9][0-9]*", _text(event, "order_id")) or
                not re.fullmatch(r"[1-9][0-9]*", _text(event, "deal_id"))):
            raise MT5JournalError(
                "position exit requires positive canonical order, deal and position identifiers"
            )
        if reason not in {
            "sl", "tp", "client", "mobile", "web", "expert",
            "stop_out", "rollover", "variation_margin", "split", "other",
        }:
            raise MT5JournalError("exit deal_reason is not a supported canonical reason")
        if not re.fullmatch(r"(?:0|[1-9][0-9]*)", reason_code):
            raise MT5JournalError("exit deal_reason_code must be a canonical non-negative integer")
        known_reason_codes = {
            "client": 0, "mobile": 1, "web": 2, "expert": 3,
            "sl": 4, "tp": 5, "stop_out": 6, "rollover": 7,
            "variation_margin": 8, "split": 9,
        }
        numeric_reason_code = int(reason_code, 10)
        if reason in known_reason_codes and numeric_reason_code != known_reason_codes[reason]:
            raise MT5JournalError("exit deal_reason token conflicts with broker reason code")
        if reason == "other" and numeric_reason_code in known_reason_codes.values():
            raise MT5JournalError("other exit deal_reason conflicts with a known broker reason code")
        if parent_local_id:
            raise MT5JournalError("position exit event cannot contain parent_local_request_id")
        return

    if event_type == "REQUEST_PREPARED" and _text(event, "role") == "timed_exit":
        if not re.fullmatch(r"[1-9][0-9]*", position_id) or not re.fullmatch(
            r"[A-Za-z0-9._:-]+", parent_local_id
        ):
            raise MT5JournalError(
                "timed exit request requires positive position_id and parent_local_request_id"
            )
        if reason or reason_code or exit_local_id:
            raise MT5JournalError("timed exit request cannot contain exit-deal metadata")
        return

    if event_type in ("ORDER_BOUND", "ORDER_RECOVERED", "REQUEST_STATE"):
        if not re.fullmatch(r"[1-9][0-9]*", _text(event, "order_id")):
            raise MT5JournalError(f"{event_type} requires a positive canonical broker order ticket")

    if position_id or reason or reason_code or exit_local_id or parent_local_id:
        raise MT5JournalError(
            f"{event_type} cannot contain position or exit metadata"
        )


def recover_mt5_demo_journal(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Replay journal events into canonical request/fill CSV rows.

    Canonical event types:
      REQUEST_PREPARED: durable quote + request metadata, written before send.
      ORDER_BOUND: broker order ID returned by MT5.
      ORDER_RECOVERED: order ID reconciled after restart by exact client tag.
      DEAL_RECORDED: one durable event per deal/partial fill.
      REQUEST_STATE: lifecycle state; state="finalized" closes the order.
    Legacy ORDER_ACCEPTED, FILL_CAPTURED, and ORDER_FINALIZED names remain
    accepted for backward compatibility.

    Exact duplicate event IDs are idempotent. Conflicting event-ID reuse,
    ambiguous IDs, unmatched fills, and non-demo/non-XAUUSD data fail closed.
    Prepared requests without a resolved order ID remain explicitly unresolved.
    """
    if isinstance(rows, (str, bytes, Mapping)):
        raise MT5JournalError("journal rows must be an iterable of row objects")
    try:
        raw_rows = list(rows)
    except TypeError as exc:
        raise MT5JournalError("journal rows must be iterable") from exc

    events: dict[str, tuple[Any, ...]] = {}
    prepared: dict[str, dict[str, Any]] = {}
    order_to_local: dict[str, str] = {}
    finalized: set[str] = set()
    seen_deals: set[str] = set()
    fill_rows: list[dict[str, Any]] = []
    exit_rows: list[dict[str, Any]] = []
    position_to_local: dict[str, str] = {}
    local_to_position: dict[str, str] = {}
    legacy_entry_requests: set[str] = set()
    entry_volume_by_position: dict[str, float] = {}
    exit_volume_by_position: dict[str, float] = {}
    exit_order_to_position: dict[str, str] = {}

    for row in raw_rows:
        if not isinstance(row, Mapping):
            raise MT5JournalError("journal row must be an object")
        missing = [field for field in MT5_JOURNAL_FIELDS if field not in row]
        if missing:
            raise MT5JournalError("missing journal field(s): " + ", ".join(missing))
        _validate_event_shape(row)
        event_type = _text(row, "event_type")
        aliases = {
            "ORDER_ACCEPTED": "ORDER_BOUND",
            "FILL_CAPTURED": "DEAL_RECORDED",
            "ORDER_FINALIZED": "REQUEST_STATE",
        }
        canonical_type = aliases.get(event_type, event_type)
        if canonical_type not in (
            "REQUEST_PREPARED", "ORDER_BOUND", "ORDER_RECOVERED",
            "DEAL_RECORDED", "POSITION_EXIT_RECORDED", "REQUEST_STATE",
        ):
            raise MT5JournalError(f"unsupported event_type: {event_type}")

        is_v3 = any(field in row for field in _V3_POSITION_FIELDS)
        is_v2 = any(field in row for field in _TIMESTAMP_METADATA_FIELDS)
        if is_v3:
            _validate_v3_event_metadata(row)
        elif is_v2:
            _validate_v2_timestamp_metadata(row)

        event_id = _text(row, "event_id")
        fingerprint = (
            tuple((field, row.get(field)) for field in MT5_JOURNAL_FIELDS)
            + tuple((field, row.get(field)) for field in _TIMESTAMP_METADATA_FIELDS)
            + tuple((field, row.get(field)) for field in _V3_POSITION_FIELDS)
            + (("state", row.get("state")),)
        )
        if event_id in events:
            if events[event_id] != fingerprint:
                raise MT5JournalError(f"conflicting duplicate event_id: {event_id}")
            continue
        events[event_id] = fingerprint

        local_id = _text(row, "local_request_id")
        _text(row, "event_time_utc")

        if event_type == "REQUEST_PREPARED":
            if local_id in prepared:
                raise MT5JournalError(f"duplicate local_request_id: {local_id}")
            account_mode = _text(row, "account_mode").lower()
            if account_mode != "demo":
                raise MT5JournalError("journal accepts demo accounts only")
            symbol = _text(row, "symbol")
            if symbol != "XAUUSD":
                raise MT5JournalError("journal accepts exact XAUUSD only")
            side = _text(row, "side").lower()
            if side not in ("buy", "sell"):
                raise MT5JournalError("request side must be buy or sell")
            bid = _number(row, "bid", positive=True)
            ask = _number(row, "ask", positive=True)
            if ask < bid:
                raise MT5JournalError("request ask must be >= bid")
            volume = _number(row, "requested_volume_lots", positive=True)
            pip_size = _number(row, "pip_size", positive=True)
            if is_v3 and _text(row, "role") == "timed_exit":
                target_position = row["position_id"]
                parent_local = row["parent_local_request_id"]
                if position_to_local.get(target_position) != parent_local:
                    raise MT5JournalError(
                        "timed exit request position/parent lineage does not match an established entry"
                    )
                parent_request = prepared.get(parent_local)
                if parent_request is None or parent_request["role"] != "entry":
                    raise MT5JournalError("timed exit parent must be an established entry request")
                expected_exit_side = "sell" if parent_request["side"] == "buy" else "buy"
                if _text(row, "side").lower() != expected_exit_side:
                    raise MT5JournalError("timed exit request side conflicts with parent position direction")

            prepared[local_id] = {
                "client_tag": _text(row, "client_tag"),
                "request_time_utc": _text(row, "request_time_utc"),
                "broker": _text(row, "broker"),
                "account_type": _text(row, "account_type"),
                "account_mode": "demo",
                "symbol": "XAUUSD",
                "side": side,
                "role": _text(row, "role"),
                "bid": bid,
                "ask": ask,
                "volume_lots": volume,
                "pip_size": pip_size,
                "session": _text(row, "session"),
                "volatility_regime": _text(row, "volatility_regime"),
                "server_utc_offset_seconds": (
                    row["server_utc_offset_seconds"] if is_v2 else ""
                ),
                "position_id": row.get("position_id", ""),
                "parent_local_request_id": row.get("parent_local_request_id", ""),
                "order_id": "",
            }
            continue

        aliases = {
            "ORDER_ACCEPTED": "ORDER_BOUND",
            "FILL_CAPTURED": "DEAL_RECORDED",
            "ORDER_FINALIZED": "REQUEST_STATE",
        }
        canonical_type = aliases.get(event_type, event_type)
        if canonical_type not in (
            "ORDER_BOUND", "ORDER_RECOVERED", "DEAL_RECORDED",
            "POSITION_EXIT_RECORDED", "REQUEST_STATE"
        ):
            raise MT5JournalError(f"unsupported event_type: {event_type}")

        request = prepared.get(local_id)
        if request is None:
            raise MT5JournalError(
                f"{event_type} references unknown local_request_id: {local_id}"
            )

        if canonical_type in ("ORDER_BOUND", "ORDER_RECOVERED"):
            client_tag = _text(row, "client_tag")
            if client_tag != request["client_tag"]:
                raise MT5JournalError(
                    f"client_tag does not match local_request_id {local_id}"
                )
            order_id = _text(row, "order_id")
            if request["order_id"] and request["order_id"] != order_id:
                raise MT5JournalError(f"local_request_id {local_id} maps to multiple orders")
            existing_local = order_to_local.get(order_id)
            if existing_local is not None and existing_local != local_id:
                raise MT5JournalError(f"order_id {order_id} maps to multiple requests")
            request["order_id"] = order_id
            order_to_local[order_id] = local_id
            continue

        if canonical_type == "DEAL_RECORDED":
            order_id = _text(row, "order_id")
            deal_id = _text(row, "deal_id")
            if not request["order_id"] or request["order_id"] != order_id:
                raise MT5JournalError(
                    f"fill order_id {order_id} does not match acknowledged request {local_id}"
                )
            if deal_id in seen_deals:
                raise MT5JournalError(f"duplicate deal_id: {deal_id}")
            seen_deals.add(deal_id)
            fill_price = _number(row, "fill_price", positive=True)
            fill_volume = _number(row, "fill_volume_lots", positive=True)
            deal_time_raw = _text(row, "deal_time_msc")
            try:
                deal_time_msc = int(deal_time_raw, 10)
            except ValueError as exc:
                raise MT5JournalError("deal_time_msc must be an integer") from exc
            if deal_time_msc < 0:
                raise MT5JournalError("deal_time_msc must be non-negative")

            position_id = ""
            if is_v3:
                position_id = _text(row, "position_id")
                if local_id in legacy_entry_requests:
                    raise MT5JournalError(
                        f"legacy entry fill for request {local_id} has no position lineage"
                    )
                if request["role"] != "entry":
                    raise MT5JournalError("position lineage entry deal must reference an entry request")
                existing_local = position_to_local.get(position_id)
                if existing_local is not None and existing_local != local_id:
                    raise MT5JournalError(
                        f"position_id {position_id} maps to multiple entry requests"
                    )
                existing_position = local_to_position.get(local_id)
                if existing_position is not None and existing_position != position_id:
                    raise MT5JournalError(
                        f"entry request {local_id} maps to multiple position identifiers"
                    )
                position_to_local[position_id] = local_id
                local_to_position[local_id] = position_id
                entry_volume_by_position[position_id] = (
                    entry_volume_by_position.get(position_id, 0.0) + fill_volume
                )
            elif request["role"] == "entry":
                if local_id in local_to_position:
                    raise MT5JournalError(
                        f"legacy entry fill for request {local_id} conflicts with v3 position lineage"
                    )
                legacy_entry_requests.add(local_id)

            fill_row = {
                "timestamp": _text(row, "event_time_utc"),
                "deal_time_utc": row.get("deal_time_utc", ""),
                "deal_server_utc_offset_seconds": row.get(
                    "deal_server_utc_offset_seconds", ""
                ),
                "deal_time_utc_status": (
                    row.get("deal_time_utc_status", "unknown")
                ),
                "broker": request["broker"],
                "account_type": request["account_type"],
                "account_mode": "demo",
                "symbol": "XAUUSD",
                "session": request["session"],
                "side": request["side"],
                "execution_type": "market",
                "bid": str(request["bid"]),
                "ask": str(request["ask"]),
                "reference_price": str(
                    request["ask"] if request["side"] == "buy" else request["bid"]
                ),
                "fill_price": str(fill_price),
                "spread_price": str(request["ask"] - request["bid"]),
                "volume_lots": str(fill_volume),
                "pip_size": str(request["pip_size"]),
                "volatility_regime": request["volatility_regime"],
                "deal_id": deal_id,
                "order_id": order_id,
                "order_role": request["role"],
                "request_time_utc": request["request_time_utc"],
                "deal_time_msc": str(deal_time_msc),
            }
            if is_v3:
                fill_row["position_id"] = position_id
            fill_rows.append(fill_row)
            continue

        if canonical_type == "POSITION_EXIT_RECORDED":
            position_id = _text(row, "position_id")
            owner_local = position_to_local.get(position_id)
            if owner_local is None or owner_local != local_id:
                raise MT5JournalError(
                    f"exit position_id {position_id} has no unique matching entry request"
                )
            if request["role"] != "entry":
                raise MT5JournalError("exit local_request_id must identify the parent entry request")
            exit_order_id = _text(row, "order_id")
            deal_id = _text(row, "deal_id")
            if deal_id in seen_deals:
                raise MT5JournalError(f"duplicate deal_id across entry and exit events: {deal_id}")
            seen_deals.add(deal_id)
            expected_exit_side = "sell" if request["side"] == "buy" else "buy"
            actual_exit_side = _text(row, "side").lower()
            if actual_exit_side != expected_exit_side:
                raise MT5JournalError("exit deal side/direction is not opposite the entry position")
            price = _number(row, "fill_price", positive=True)
            volume = _number(row, "fill_volume_lots", positive=True)
            time_raw = _text(row, "deal_time_msc")
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)", time_raw):
                raise MT5JournalError("exit deal_time_msc must be a canonical non-negative integer")
            time_msc = int(time_raw, 10)
            exit_local_id = row["exit_local_request_id"] if is_v3 else ""
            if exit_order_id == request["order_id"]:
                raise MT5JournalError("position exit must use a distinct broker order ticket from its entry")
            bound_owner = order_to_local.get(exit_order_id)
            if bound_owner is not None and bound_owner != exit_local_id:
                raise MT5JournalError("position exit order ticket conflicts with another prepared request")
            if exit_local_id:
                exit_request = prepared.get(exit_local_id)
                if exit_request is None or exit_request["role"] != "timed_exit":
                    raise MT5JournalError("exit_local_request_id must identify a prepared timed_exit request")
                bound_exit_order = exit_request["order_id"]
                if not bound_exit_order or bound_exit_order != exit_order_id or bound_owner != exit_local_id:
                    raise MT5JournalError("timed exit must match its exact bound broker order ticket")
                if (exit_request["position_id"] != position_id or
                        exit_request["parent_local_request_id"] != local_id):
                    raise MT5JournalError(
                        "timed exit request is not bound to this exact parent position"
                    )
                if (exit_request["symbol"] != request["symbol"] or
                        exit_request["side"] != actual_exit_side):
                    raise MT5JournalError("timed exit request symbol or side conflicts with parent position")
            prior_position = exit_order_to_position.get(exit_order_id)
            if prior_position is not None and prior_position != position_id:
                raise MT5JournalError("one exit order ticket cannot be assigned to multiple positions")
            exit_order_to_position[exit_order_id] = position_id
            exit_volume_by_position[position_id] = (
                exit_volume_by_position.get(position_id, 0.0) + volume
            )
            if exit_volume_by_position[position_id] > entry_volume_by_position.get(position_id, 0.0) + 1e-8:
                raise MT5JournalError("aggregate exit volume exceeds entry volume for position")
            exit_rows.append({
                "timestamp": _text(row, "event_time_utc"),
                "broker": request["broker"],
                "account_type": request["account_type"],
                "account_mode": "demo",
                "symbol": "XAUUSD",
                "position_id": position_id,
                "entry_local_request_id": local_id,
                "exit_local_request_id": exit_local_id,
                "exit_order_id": exit_order_id,
                "exit_deal_id": deal_id,
                "deal_reason": _text(row, "deal_reason"),
                "deal_reason_code": _text(row, "deal_reason_code"),
                "position_side": request["side"],
                "exit_side": actual_exit_side,
                "fill_price": _text(row, "fill_price"),
                "volume_lots": _text(row, "fill_volume_lots"),
                "deal_time_msc": str(time_msc),
                "deal_time_utc": row.get("deal_time_utc", ""),
                "deal_server_utc_offset_seconds": row.get("deal_server_utc_offset_seconds", ""),
                "deal_time_utc_status": row.get("deal_time_utc_status", "unknown"),
            })
            continue

        if canonical_type == "REQUEST_STATE":
            state = _text(row, "state").lower() if "state" in row else (
                "finalized" if event_type == "ORDER_FINALIZED" else ""
            )
            if state != "finalized":
                raise MT5JournalError("REQUEST_STATE state must be finalized")
            order_id = _text(row, "order_id")
            if not request["order_id"] or request["order_id"] != order_id:
                raise MT5JournalError(
                    f"finalized order_id {order_id} does not match request {local_id}"
                )
            finalized.add(order_id)

    request_rows = []
    for request in prepared.values():
        if request["order_id"]:
            request_rows.append({field: str(request[field]) for field in _REQUEST_FIELDS})
    unresolved = sorted(
        local_id for local_id, request in prepared.items() if not request["order_id"]
    )
    return {
        "request_rows": request_rows,
        "fill_rows": fill_rows,
        "exit_rows": exit_rows,
        "completed_order_ids": finalized,
        "unresolved_local_request_ids": unresolved,
    }


# Binary JSONL framing: 8 hex payload-length bytes, ':', SHA-256 hex,
# ':', UTF-8 JSON envelope, '\\n'. The envelope carries an explicit version.
_JOURNAL_SCHEMA_VERSION = 3
_SUPPORTED_JOURNAL_SCHEMA_VERSIONS = (1, 2, 3)
_JOURNAL_HEADER_SIZE = 8 + 1 + 64 + 1


def _journal_has_incomplete_tail(path: str | os.PathLike[str]) -> bool:
    """Return whether replay stopped before the physical end of the journal.

    replay_journal() is called first, so every complete frame before this
    boundary has already passed header, checksum, JSON, and schema validation.
    """
    journal_path = Path(path)
    try:
        raw = journal_path.read_bytes()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise MT5JournalError(f"could not inspect journal tail: {exc}") from exc

    offset = 0
    while offset < len(raw):
        remaining = len(raw) - offset
        if remaining < _JOURNAL_HEADER_SIZE:
            return True
        header = raw[offset:offset + _JOURNAL_HEADER_SIZE]
        # replay_journal() has already rejected malformed complete headers.
        try:
            payload_length = int(header[:8], 16)
        except ValueError as exc:
            raise MT5JournalError("corrupt journal record header") from exc
        payload_start = offset + _JOURNAL_HEADER_SIZE
        payload_end = payload_start + payload_length
        if payload_end >= len(raw):
            return True
        if raw[payload_end:payload_end + 1] != b"\n":
            raise MT5JournalError("corrupt journal record terminator")
        offset = payload_end + 1
    return False


def append_event(path: str | os.PathLike[str], event: Mapping[str, Any]) -> None:
    """Durably append one versioned event; exact event-ID retries are no-ops.

    A conflicting reuse of event_id is rejected. The file is flushed and
    fsync'd before this function returns, so callers may submit an MT5 order
    only after REQUEST_PREPARED has been persisted successfully.
    """
    if not isinstance(event, Mapping):
        raise MT5JournalError("journal event must be an object")
    event_id = _text(event, "event_id")
    existing = replay_journal(path)
    if _journal_has_incomplete_tail(path):
        raise MT5JournalError(
            "cannot append behind an incomplete final journal tail; recover it first"
        )
    for record in existing:
        if _text(record, "event_id") == event_id:
            if dict(record) == dict(event):
                return
            raise MT5JournalError(f"conflicting duplicate event_id: {event_id}")

    # Preserve the historical v2 wire shape for events without v3 lineage
    # fields. New position-aware events are framed as schema v3.
    is_v3 = any(field in event for field in _V3_POSITION_FIELDS)
    if is_v3:
        _validate_v3_event_metadata(event)
    else:
        _validate_v2_timestamp_metadata(event)

    envelope = {
        "schema_version": _JOURNAL_SCHEMA_VERSION if is_v3 else 2,
        "event": dict(event),
    }
    try:
        payload = json.dumps(
            envelope, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MT5JournalError("journal event is not valid JSON data") from exc
    digest = hashlib.sha256(payload).hexdigest().encode("ascii")
    header = f"{len(payload):08x}:".encode("ascii") + digest + b":"
    record = header + payload + b"\n"

    journal_path = Path(path)
    try:
        with journal_path.open("ab") as handle:
            handle.write(record)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise MT5JournalError(f"could not durably append journal event: {exc}") from exc


def replay_journal(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Read versioned journal records, ignoring only an incomplete final append.

    Complete malformed records, checksum failures, unsupported schema versions,
    and non-object events fail closed. An absent journal is an empty journal.
    """
    journal_path = Path(path)
    try:
        raw = journal_path.read_bytes()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise MT5JournalError(f"could not read journal: {exc}") from exc

    records: list[dict[str, Any]] = []
    offset = 0
    while offset < len(raw):
        remaining = len(raw) - offset
        if remaining < _JOURNAL_HEADER_SIZE:
            # A short header at EOF is the only safe interpretation here:
            # no complete record boundary exists after the last good record.
            break

        header = raw[offset:offset + _JOURNAL_HEADER_SIZE]
        if header[8:9] != b":" or header[73:74] != b":":
            raise MT5JournalError("corrupt journal record header")
        length_bytes = header[:8]
        digest_bytes = header[9:73]
        try:
            payload_length = int(length_bytes, 16)
            expected_digest = digest_bytes.decode("ascii")
        except (ValueError, UnicodeDecodeError) as exc:
            raise MT5JournalError("corrupt journal record header") from exc
        if len(expected_digest) != 64 or any(
            character not in "0123456789abcdef" for character in expected_digest
        ):
            raise MT5JournalError("corrupt journal checksum header")

        payload_start = offset + _JOURNAL_HEADER_SIZE
        payload_end = payload_start + payload_length
        if payload_end >= len(raw):
            # Missing payload bytes or final newline means the last append was
            # interrupted. Do not forgive this condition for interior records.
            break
        if raw[payload_end:payload_end + 1] != b"\n":
            raise MT5JournalError("corrupt journal record terminator")

        payload = raw[payload_start:payload_end]
        actual_digest = hashlib.sha256(payload).hexdigest()
        if actual_digest != expected_digest:
            raise MT5JournalError("journal checksum mismatch; corrupt record")

        try:
            envelope = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MT5JournalError("corrupt journal JSON payload") from exc
        if not isinstance(envelope, dict):
            raise MT5JournalError("journal envelope must be an object")
        if set(envelope) != {"event", "schema_version"}:
            raise MT5JournalError("journal envelope contains unknown or missing fields")
        schema_version = envelope.get("schema_version")
        if type(schema_version) is not int or schema_version not in _SUPPORTED_JOURNAL_SCHEMA_VERSIONS:
            raise MT5JournalError("unsupported journal schema_version")
        event = envelope.get("event")
        if not isinstance(event, dict):
            raise MT5JournalError("journal event payload must be an object")
        _validate_event_shape(event, require_canonical_order=True)
        _text(event, "event_id")
        if schema_version < 3 and any(
            field in event for field in _V3_POSITION_FIELDS
        ):
            raise MT5JournalError("legacy journal frame contains schema-v3 position metadata")
        if schema_version == 1 and any(
            field in event for field in _TIMESTAMP_METADATA_FIELDS
        ):
            raise MT5JournalError("schema-v1 event contains schema-v2 timestamp metadata")
        if schema_version == 2:
            _validate_v2_timestamp_metadata(event)
        if schema_version == 3:
            _validate_v3_event_metadata(event)
        records.append(event)
        offset = payload_end + 1

    # Check event-ID consistency during physical replay as well as semantic
    # replay; this prevents an append retry from hiding a conflicting record.
    by_id: dict[str, dict[str, Any]] = {}
    for event in records:
        event_id = _text(event, "event_id")
        previous = by_id.get(event_id)
        if previous is not None and previous != event:
            raise MT5JournalError(f"conflicting duplicate event_id: {event_id}")
        by_id[event_id] = event
    return records


def reconcile_execution_history(
    events: Iterable[Mapping[str, Any]],
    orders: Iterable[Mapping[str, Any]],
    deals: Iterable[Mapping[str, Any]],
    *,
    observed_at_utc: str,
) -> dict[str, Any]:
    """Reconcile journal state with MT5 history using exact identifiers only.

    V3 entry deals establish position lineage first; broker exit deals are then
    reconciled through that exact position identifier and returned as separate
    POSITION_EXIT_RECORDED events and new_exit_rows. No time/price/volume
    matching is used to infer ownership.

    The caller supplies and reuses the same canonical UTC observation time
    when retrying an append batch, keeping deterministic recovery event IDs
    idempotent. It is distinct from each deal's server execution time.
    """
    _canonical_utc(observed_at_utc, "observed_at_utc")

    def result(status: str, *, new_events=None, new_fill_rows=None,
               new_exit_rows=None, unresolved=None,
               reason: str = "") -> dict[str, Any]:
        return {
            "status": status,
            "new_events": list(new_events or []),
            "new_fill_rows": list(new_fill_rows or []),
            "new_exit_rows": list(new_exit_rows or []),
            "unresolved_local_request_ids": sorted(unresolved or []),
            "halt_reason": reason,
        }

    try:
        event_rows = list(events)
        order_rows = list(orders)
        deal_rows = list(deals)
        replay = recover_mt5_demo_journal(event_rows)
    except (MT5JournalError, TypeError) as exc:
        return result("halted", reason=f"journal validation failed: {exc}")

    prepared_by_id: dict[str, Mapping[str, Any]] = {}
    order_to_local: dict[str, str] = {}
    existing_deals: dict[str, Mapping[str, Any]] = {}
    existing_exit_deals: dict[str, Mapping[str, Any]] = {}
    for event in event_rows:
        if not isinstance(event, Mapping):
            return result("halted", reason="journal contains a non-object event")
        event_type = event.get("event_type")
        local_id = str(event.get("local_request_id", ""))
        if event_type == "REQUEST_PREPARED":
            prepared_by_id[local_id] = event
        elif event_type in ("ORDER_BOUND", "ORDER_ACCEPTED", "ORDER_RECOVERED"):
            order_id = str(event.get("order_id", ""))
            if order_id:
                order_to_local[order_id] = local_id
        elif event_type in ("DEAL_RECORDED", "FILL_CAPTURED"):
            deal_id = str(event.get("deal_id", ""))
            if deal_id:
                existing_deals[deal_id] = event
        elif event_type == "POSITION_EXIT_RECORDED":
            deal_id = str(event.get("deal_id", ""))
            if deal_id:
                existing_exit_deals[deal_id] = event

    unresolved = set(replay["unresolved_local_request_ids"])
    new_events: list[dict[str, Any]] = []
    for local_id in sorted(prepared_by_id):
        prepared_event = prepared_by_id[local_id]
        known_order = next(
            (oid for oid, mapped in order_to_local.items() if mapped == local_id), ""
        )
        if known_order:
            candidates = [
                row for row in order_rows
                if isinstance(row, Mapping)
                and str(row.get("ticket", "")) == known_order
            ]
        else:
            tag = str(prepared_event.get("client_tag", ""))
            candidates = [
                row for row in order_rows
                if isinstance(row, Mapping) and row.get("comment") == tag
            ]

        if not candidates:
            unresolved.add(local_id)
            continue
        if len(candidates) != 1:
            return result(
                "halted", new_events=new_events, unresolved=unresolved,
                reason=f"ambiguous exact client_tag match for request {local_id}",
            )

        broker_order = candidates[0]
        ticket = str(broker_order.get("ticket", ""))
        if not ticket:
            return result("halted", reason="matched MT5 order has no ticket")
        if broker_order.get("comment") != str(prepared_event.get("client_tag", "")):
            return result("halted", reason=f"order {ticket} client_tag conflicts with journal")
        if broker_order.get("symbol") != "XAUUSD":
            return result("halted", reason=f"order {ticket} has unexpected symbol")
        if str(broker_order.get("side", "")).lower() != str(
            prepared_event.get("side", "")
        ).lower():
            return result("halted", reason=f"order {ticket} side conflicts with journal")
        try:
            order_volume = float(broker_order.get("volume_lots"))
            requested_volume = float(prepared_event.get("requested_volume_lots"))
        except (TypeError, ValueError):
            return result("halted", reason=f"order {ticket} has invalid volume")
        if (not math.isfinite(order_volume) or order_volume <= 0
                or not math.isfinite(requested_volume)
                or abs(order_volume - requested_volume) > 1e-8):
            return result("halted", reason=f"order {ticket} volume conflicts with journal")
        if known_order and ticket != known_order:
            return result("halted", reason=f"request {local_id} maps to multiple orders")
        other_local = order_to_local.get(ticket)
        if other_local is not None and other_local != local_id:
            return result("halted", reason=f"order {ticket} maps to multiple requests")

        if not known_order:
            recovered = dict(prepared_event)
            recovered.update({
                "event_id": f"RECOVERED-ORDER-{ticket}",
                "event_type": "ORDER_RECOVERED",
                "event_time_utc": observed_at_utc,
                "order_id": ticket,
                "deal_id": "",
                "client_tag": str(prepared_event["client_tag"]),
            })
            for field in (
                "request_time_utc", "broker", "account_type", "account_mode",
                "symbol", "side", "role", "bid", "ask",
                "requested_volume_lots", "pip_size", "session",
                "volatility_regime", "fill_price", "fill_volume_lots",
                "deal_time_msc",
            ):
                recovered[field] = ""
            for field in _TIMESTAMP_METADATA_FIELDS:
                recovered[field] = ""
            recovered["client_tag"] = str(prepared_event["client_tag"])
            recovered["order_id"] = ticket
            new_events.append(recovered)
            order_to_local[ticket] = local_id
        unresolved.discard(local_id)

    if unresolved:
        return result(
            "unresolved", new_events=new_events, unresolved=unresolved,
            reason="one or more prepared requests have no exact MT5 order match",
        )

    request_by_order = {
        oid: prepared_by_id[local_id]
        for oid, local_id in order_to_local.items()
        if local_id in prepared_by_id
    }
    new_deal_ids: set[str] = set()
    seen_history_deal_ids: set[str] = set()
    for broker_deal in deal_rows:
        if not isinstance(broker_deal, Mapping):
            return result("halted", reason="MT5 history contains a non-object deal")
        order_ticket = str(broker_deal.get("order_ticket", ""))
        if order_ticket not in request_by_order:
            continue
        deal_ticket = str(broker_deal.get("ticket", ""))
        if not deal_ticket:
            return result("halted", reason="matched MT5 deal has no ticket")
        request = request_by_order[order_ticket]
        if ("entry_type" not in broker_deal and
                any(field in request for field in _V3_POSITION_FIELDS)):
            return result(
                "halted", reason=f"v3 deal {deal_ticket} has no explicit broker entry type"
            )
        entry_type = str(broker_deal.get("entry_type", "in")).lower()
        if entry_type in ("out", "deal_entry_out", "1"):
            # Broker-generated exits are reconciled in a separate position-
            # lineage pass after all entry deals have established ownership.
            continue
        if entry_type not in ("in", "deal_entry_in", "0"):
            return result(
                "halted", reason=f"deal {deal_ticket} uses unsupported entry type"
            )
        if deal_ticket in seen_history_deal_ids:
            return result("halted", reason=f"duplicate deal ticket in MT5 history: {deal_ticket}")
        seen_history_deal_ids.add(deal_ticket)
        prepared_event = prepared_by_id[order_to_local[order_ticket]]
        is_v3_entry = any(field in prepared_event for field in _V3_POSITION_FIELDS)
        broker_position_id = str(broker_deal.get("position_id", ""))
        if is_v3_entry and not re.fullmatch(r"[1-9][0-9]*", broker_position_id):
            return result(
                "halted", reason=f"entry deal {deal_ticket} has no canonical broker position identifier"
            )
        try:
            price = float(broker_deal.get("price"))
            volume = float(broker_deal.get("volume_lots"))
            time_msc = int(broker_deal.get("time_msc"))
        except (TypeError, ValueError):
            return result("halted", reason=f"deal {deal_ticket} has invalid execution data")
        if (not math.isfinite(price) or price <= 0 or
                not math.isfinite(volume) or volume <= 0 or time_msc < 0):
            return result("halted", reason=f"deal {deal_ticket} has invalid execution data")
        if (broker_deal.get("symbol") != "XAUUSD" or
                str(broker_deal.get("side", "")).lower() !=
                str(request.get("side", "")).lower()):
            return result("halted", reason=f"deal {deal_ticket} conflicts with request")

        prior = existing_deals.get(deal_ticket)
        if prior is not None:
            try:
                prior_order = str(prior.get("order_id", ""))
                prior_price = float(prior.get("fill_price"))
                prior_volume = float(prior.get("fill_volume_lots"))
                prior_time = int(prior.get("deal_time_msc"))
            except (TypeError, ValueError):
                return result("halted", reason=f"journal deal {deal_ticket} is malformed")
            prior_position = str(prior.get("position_id", ""))
            if (prior_order != order_ticket or
                    abs(prior_price - price) > 1e-10 or
                    abs(prior_volume - volume) > 1e-10 or prior_time != time_msc or
                    (is_v3_entry and prior_position != broker_position_id)):
                return result(
                    "halted", reason=f"deal {deal_ticket} conflicts with journaled fill data"
                )
            continue
        if deal_ticket in new_deal_ids:
            return result("halted", reason=f"duplicate deal ticket in MT5 history: {deal_ticket}")
        new_deal_ids.add(deal_ticket)

        captured = dict(request)
        captured.update({
            "event_id": f"RECOVERED-DEAL-{deal_ticket}",
            "event_type": "DEAL_RECORDED",
            "event_time_utc": observed_at_utc,
            "order_id": order_ticket,
            "deal_id": deal_ticket,
            "fill_price": str(price),
            "fill_volume_lots": str(volume),
            "deal_time_msc": str(time_msc),
            "server_utc_offset_seconds": "",
            "deal_time_utc": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
        })
        if is_v3_entry:
            captured["position_id"] = broker_position_id
        new_events.append(captured)

    # Build the exact position-to-entry map only after every recoverable entry
    # deal has been processed. Broker history enumeration order is not identity.
    position_owner: dict[str, str] = {}
    position_entry_order: dict[str, str] = {}
    for event in event_rows + new_events:
        if event.get("event_type") != "DEAL_RECORDED":
            continue
        position_id = str(event.get("position_id", ""))
        if not position_id:
            continue
        local_id = str(event.get("local_request_id", ""))
        if local_id not in prepared_by_id:
            return result("halted", new_events=new_events, reason="entry position has no prepared request")
        prior_owner = position_owner.get(position_id)
        if prior_owner is not None and prior_owner != local_id:
            return result("halted", new_events=new_events, reason="position identifier maps to multiple entry requests")
        position_owner[position_id] = local_id
        try:
            entry_volume = float(event.get("fill_volume_lots"))
        except (TypeError, ValueError):
            return result("halted", new_events=new_events, reason="entry position has invalid journaled volume")
        if not math.isfinite(entry_volume) or entry_volume <= 0:
            return result("halted", new_events=new_events, reason="entry position has invalid journaled volume")
        position_entry_order[position_id] = str(event.get("order_id", ""))

    exit_order_to_position: dict[str, str] = {}
    seen_exit_history_deal_ids: set[str] = set()
    for prior_exit in existing_exit_deals.values():
        prior_order = str(prior_exit.get("order_id", ""))
        prior_position = str(prior_exit.get("position_id", ""))
        if prior_order and prior_position:
            previous_position = exit_order_to_position.get(prior_order)
            if previous_position is not None and previous_position != prior_position:
                return result("halted", new_events=new_events, reason="journal exit order maps to multiple positions")
            exit_order_to_position[prior_order] = prior_position

    unsupported_entry_types = {
        "inout", "deal_entry_inout", "2",
        "out_by", "deal_entry_out_by", "3",
    }
    for broker_deal in deal_rows:
        if not isinstance(broker_deal, Mapping):
            return result("halted", new_events=new_events, reason="MT5 history contains a non-object deal")
        raw_entry_type = broker_deal.get("entry_type")
        entry_type = str(raw_entry_type if raw_entry_type is not None else "").lower()
        position_id = str(broker_deal.get("position_id", ""))
        if (not entry_type and position_id in position_owner and
                broker_deal.get("symbol") == "XAUUSD"):
            return result(
                "halted", new_events=new_events,
                reason="owned position history deal has no explicit broker entry type",
            )
        if entry_type in unsupported_entry_types and position_id in position_owner:
            return result(
                "halted", new_events=new_events,
                reason="owned position contains unsupported INOUT or close-by deal semantics",
            )
        if (position_id in position_owner and broker_deal.get("symbol") == "XAUUSD" and
                entry_type not in ("in", "deal_entry_in", "0",
                                   "out", "deal_entry_out", "1")):
            return result(
                "halted", new_events=new_events,
                reason="owned position history contains an unknown broker deal entry type",
            )

    reason_tokens = {
        0: "client", 1: "mobile", 2: "web", 3: "expert", 4: "sl",
        5: "tp", 6: "stop_out", 7: "rollover", 8: "variation_margin",
        9: "split",
    }
    for broker_deal in deal_rows:
        if not isinstance(broker_deal, Mapping):
            return result("halted", new_events=new_events, reason="MT5 history contains a non-object deal")
        entry_type = str(broker_deal.get("entry_type", "in")).lower()
        if entry_type not in ("out", "deal_entry_out", "1"):
            continue
        deal_ticket = str(broker_deal.get("ticket", ""))
        if not re.fullmatch(r"[1-9][0-9]*", deal_ticket):
            return result("halted", new_events=new_events, reason="broker exit has no canonical deal ticket")
        if deal_ticket in seen_exit_history_deal_ids:
            return result("halted", new_events=new_events, reason=f"duplicate exit deal ticket in MT5 history: {deal_ticket}")
        seen_exit_history_deal_ids.add(deal_ticket)
        position_id = str(broker_deal.get("position_id", ""))
        exit_order_id = str(broker_deal.get("order_ticket", ""))
        bound_exit_local = order_to_local.get(exit_order_id, "")
        local_id = position_owner.get(position_id)
        if local_id is None:
            # An order already bound to one of our prepared requests is not an
            # unrelated account exit. In particular, a timed exit with missing
            # or mismatched position lineage must halt instead of disappearing.
            if bound_exit_local:
                bound_request = prepared_by_id.get(bound_exit_local)
                if bound_request is not None and bound_request.get("role") == "timed_exit":
                    return result(
                        "halted", new_events=new_events,
                        reason="timed-exit broker deal has no exact parent position lineage",
                    )
                return result(
                    "halted", new_events=new_events,
                    reason="broker exit deal conflicts with a prepared entry order binding",
                )
            continue
        parent = prepared_by_id[local_id]
        if (parent.get("role") != "entry" or
                broker_deal.get("symbol") != "XAUUSD" or
                not re.fullmatch(r"[1-9][0-9]*", position_id)):
            return result("halted", new_events=new_events, reason="owned broker exit has invalid symbol or position lineage")
        if not re.fullmatch(r"[1-9][0-9]*", exit_order_id):
            return result("halted", new_events=new_events, reason="owned broker exit has no canonical order ticket")
        if exit_order_id == position_entry_order.get(position_id):
            return result("halted", new_events=new_events, reason="position exit reuses its parent entry order ticket")
        side = str(broker_deal.get("side", "")).lower()
        expected_side = "sell" if str(parent.get("side", "")).lower() == "buy" else "buy"
        if side != expected_side:
            return result("halted", new_events=new_events, reason="owned broker exit direction conflicts with its entry position")
        raw_reason_code = broker_deal.get("reason_code")
        try:
            reason_code_int = int(raw_reason_code)
        except (TypeError, ValueError):
            return result("halted", new_events=new_events, reason="owned broker exit has invalid reason code")
        reason_code = str(reason_code_int)
        if reason_code_int < 0 or str(raw_reason_code) != reason_code:
            return result("halted", new_events=new_events, reason="owned broker exit reason code is not canonical")
        deal_reason = reason_tokens.get(reason_code_int, "other")
        try:
            price = float(broker_deal.get("price"))
            volume = float(broker_deal.get("volume_lots"))
            time_msc = int(broker_deal.get("time_msc"))
        except (TypeError, ValueError):
            return result("halted", new_events=new_events, reason="owned broker exit has invalid execution data")
        if (not math.isfinite(price) or price <= 0 or
                not math.isfinite(volume) or volume <= 0 or time_msc < 0):
            return result("halted", new_events=new_events, reason="owned broker exit has invalid execution data")
        if bound_exit_local:
            exit_request = prepared_by_id.get(bound_exit_local)
            if (exit_request is None or exit_request.get("role") != "timed_exit" or
                    str(exit_request.get("position_id", "")) != position_id or
                    str(exit_request.get("parent_local_request_id", "")) != local_id or
                    str(exit_request.get("side", "")).lower() != side):
                return result("halted", new_events=new_events, reason="broker exit order conflicts with exact timed-exit request lineage")
        prior_position = exit_order_to_position.get(exit_order_id)
        if prior_position is not None and prior_position != position_id:
            return result("halted", new_events=new_events, reason="one exit order ticket maps to multiple positions")
        exit_order_to_position[exit_order_id] = position_id
        if deal_ticket in existing_deals or any(
            event.get("event_type") == "DEAL_RECORDED" and
            str(event.get("deal_id", "")) == deal_ticket
            for event in new_events
        ):
            return result("halted", new_events=new_events, reason="broker exit deal ticket collides with an entry deal")
        prior_exit = existing_exit_deals.get(deal_ticket)
        if prior_exit is not None:
            try:
                matches = (
                    str(prior_exit.get("local_request_id", "")) == local_id and
                    str(prior_exit.get("position_id", "")) == position_id and
                    str(prior_exit.get("order_id", "")) == exit_order_id and
                    str(prior_exit.get("side", "")).lower() == side and
                    str(prior_exit.get("deal_reason_code", "")) == reason_code and
                    abs(float(prior_exit.get("fill_price")) - price) <= 1e-10 and
                    abs(float(prior_exit.get("fill_volume_lots")) - volume) <= 1e-10 and
                    int(prior_exit.get("deal_time_msc")) == time_msc
                )
            except (TypeError, ValueError):
                matches = False
            if not matches:
                return result("halted", new_events=new_events, reason=f"broker exit deal {deal_ticket} conflicts with journal")
            continue

        captured_exit = dict(parent)
        captured_exit.update({
            "event_id": f"{local_id}-EXIT-{deal_ticket}",
            "event_type": "POSITION_EXIT_RECORDED",
            "event_time_utc": observed_at_utc,
            "local_request_id": local_id,
            "client_tag": "",
            "order_id": exit_order_id,
            "deal_id": deal_ticket,
            "request_time_utc": "",
            "broker": "",
            "account_type": "",
            "account_mode": "",
            "symbol": "",
            "side": side,
            "role": "",
            "bid": "",
            "ask": "",
            "requested_volume_lots": "",
            "pip_size": "",
            "session": "",
            "volatility_regime": "",
            "fill_price": str(broker_deal.get("price")),
            "fill_volume_lots": str(broker_deal.get("volume_lots")),
            "deal_time_msc": str(time_msc),
            "server_utc_offset_seconds": "",
            "deal_time_utc": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
            "position_id": position_id,
            "deal_reason": deal_reason,
            "deal_reason_code": reason_code,
            "exit_local_request_id": bound_exit_local,
            "parent_local_request_id": "",
        })
        new_events.append(captured_exit)

    try:
        rebuilt = recover_mt5_demo_journal(event_rows + new_events)
    except MT5JournalError as exc:
        return result("halted", new_events=new_events, reason=f"recovered journal validation failed: {exc}")

    # Validate aggregate execution volume across the complete reconstructed
    # journal, not merely each individual fill. Open orders may remain partial;
    # finalized orders must exactly account for the requested volume.
    filled_by_order: dict[str, float] = {}
    for fill in rebuilt["fill_rows"]:
        order_id = str(fill.get("order_id", ""))
        try:
            fill_volume = float(fill.get("volume_lots"))
        except (TypeError, ValueError):
            return result("halted", reason=f"order {order_id} has invalid journaled fill volume")
        if not math.isfinite(fill_volume) or fill_volume <= 0:
            return result("halted", reason=f"order {order_id} has invalid journaled fill volume")
        filled_by_order[order_id] = filled_by_order.get(order_id, 0.0) + fill_volume

    for order_id, local_id in order_to_local.items():
        request = prepared_by_id.get(local_id)
        if request is None:
            return result("halted", reason=f"order {order_id} has no prepared request")
        try:
            requested_volume = float(request.get("requested_volume_lots"))
        except (TypeError, ValueError):
            return result("halted", reason=f"order {order_id} has invalid requested volume")
        filled_volume = filled_by_order.get(order_id, 0.0)
        if (not math.isfinite(requested_volume) or requested_volume <= 0
                or filled_volume > requested_volume + 1e-8):
            return result(
                "halted", reason=f"order {order_id} aggregate fill volume exceeds requested volume"
            )
        if (order_id in rebuilt["completed_order_ids"]
                and abs(filled_volume - requested_volume) > 1e-8):
            return result(
                "halted", reason=f"finalized order {order_id} fill volume does not equal requested volume"
            )

    prior_fill_ids = set(existing_deals)
    new_fill_rows = [
        row for row in rebuilt["fill_rows"]
        if row.get("deal_id") not in prior_fill_ids
    ]
    prior_exit_ids = set(existing_exit_deals)
    new_exit_rows = [
        row for row in rebuilt["exit_rows"]
        if row.get("exit_deal_id") not in prior_exit_ids
    ]
    return result(
        "recovered", new_events=new_events, new_fill_rows=new_fill_rows,
        new_exit_rows=new_exit_rows, unresolved=unresolved,
    )


# Canonical CSV export field order. These files are rebuildable projections of
# the journal and must never be treated as the source of truth.
_FILL_FIELDS = (
    "timestamp", "broker", "account_type", "account_mode", "symbol",
    "session", "side", "execution_type", "bid", "ask", "reference_price",
    "fill_price", "spread_price", "volume_lots", "pip_size",
    "volatility_regime", "deal_id", "order_id", "order_role",
    "request_time_utc", "deal_time_msc",
)

_EXIT_FIELDS = (
    "timestamp", "broker", "account_type", "account_mode", "symbol",
    "position_id", "entry_local_request_id", "exit_local_request_id",
    "exit_order_id", "exit_deal_id", "deal_reason", "deal_reason_code",
    "position_side", "exit_side", "fill_price", "volume_lots",
    "deal_time_msc", "deal_time_utc", "deal_server_utc_offset_seconds",
    "deal_time_utc_status",
)


def write_recovered_csvs(
    recovery: Mapping[str, Any],
    request_path: str | os.PathLike[str],
    fill_path: str | os.PathLike[str],
    exit_path: str | os.PathLike[str] | None = None,
) -> dict[str, int]:
    """Deterministically rebuild request/fill CSV projections from journal replay.

    Both files are fully rendered and staged in their destination directories
    before either destination is replaced. Each replacement is atomic on the
    destination filesystem. A process interruption between the two replaces
    can leave generations mixed; rerunning this idempotent export repairs the
    pair from the same journal replay. The append-only journal remains source
    of truth and must be replayed again after any interrupted export.
    """
    import csv
    import io
    import tempfile

    if not isinstance(recovery, Mapping):
        raise MT5JournalError("recovery result must be an object")
    unresolved = recovery.get("unresolved_local_request_ids", [])
    if unresolved:
        raise MT5JournalError("cannot export CSVs while requests remain unresolved")
    request_rows = recovery.get("request_rows")
    fill_rows = recovery.get("fill_rows")
    exit_rows = recovery.get("exit_rows", [])
    if (not isinstance(request_rows, list) or not isinstance(fill_rows, list)
            or not isinstance(exit_rows, list)):
        raise MT5JournalError(
            "recovery result must contain request_rows, fill_rows and exit_rows lists"
        )
    if exit_rows and exit_path is None:
        raise MT5JournalError("exit CSV destination is required when position exits exist")

    request_destination = Path(request_path)
    fill_destination = Path(fill_path)
    exit_destination = Path(exit_path) if exit_path is not None else None
    destinations = [request_destination, fill_destination]
    if exit_destination is not None:
        destinations.append(exit_destination)
    if len({destination.resolve() for destination in destinations}) != len(destinations):
        raise MT5JournalError("request, fill and exit CSV destinations must be different")
    for destination in destinations:
        if not destination.parent.is_dir():
            raise MT5JournalError(f"CSV destination directory does not exist: {destination.parent}")

    def render(rows: list[Any], fields: tuple[str, ...], label: str) -> bytes:
        output = io.StringIO(newline="")
        writer = csv.DictWriter(
            output, fieldnames=fields, extrasaction="raise", lineterminator="\n"
        )
        writer.writeheader()
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise MT5JournalError(f"{label} row {index} must be an object")
            missing = [field for field in fields if field not in row]
            if missing:
                raise MT5JournalError(
                    f"{label} row {index} is missing fields: " + ", ".join(missing)
                )
            writer.writerow({field: row[field] for field in fields})
        return output.getvalue().encode("utf-8")

    request_bytes = render(request_rows, _REQUEST_FIELDS, "request")
    fill_bytes = render(fill_rows, _FILL_FIELDS, "fill")
    exit_bytes = (
        render(exit_rows, _EXIT_FIELDS, "exit") if exit_destination is not None else None
    )
    staged: list[tuple[Path, Path]] = []
    try:
        projections = [
            (request_destination, request_bytes),
            (fill_destination, fill_bytes),
        ]
        if exit_destination is not None and exit_bytes is not None:
            projections.append((exit_destination, exit_bytes))
        for destination, content in projections:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=destination.parent,
                prefix=f".{destination.name}.", suffix=".tmp", delete=False,
            ) as handle:
                temporary = Path(handle.name)
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            staged.append((temporary, destination))
        for temporary, destination in staged:
            os.replace(temporary, destination)
    except OSError as exc:
        raise MT5JournalError(f"could not replace recovered CSV export: {exc}") from exc
    finally:
        for temporary, _ in staged:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    counts = {"request_rows": len(request_rows), "fill_rows": len(fill_rows)}
    if exit_destination is not None:
        counts["exit_rows"] = len(exit_rows)
    return counts


def run_mt5_recovery_gate(
    journal_path: str | os.PathLike[str],
    orders: Iterable[Mapping[str, Any]] | None,
    deals: Iterable[Mapping[str, Any]] | None,
    request_csv_path: str | os.PathLike[str],
    fill_csv_path: str | os.PathLike[str],
    *,
    history_complete: bool,
    exit_csv_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Reconcile MT5 history, persist recovered events, rebuild CSVs, and gate arming.

    history_complete must come from the MT5 adapter after it positively
    confirms that the relevant order and deal history queries succeeded.
    Empty lists are valid only when that confirmation is true. This prevents
    an unavailable history query from being mistaken for an empty account.
    This function never submits orders; ready only means local state is
    internally consistent and contains no unresolved prepared request.
    """
    def halted(reason: str) -> dict[str, Any]:
        return {
            "status": "halted", "ready": False,
            "unresolved_local_request_ids": [], "halt_reason": reason,
            "request_rows": 0, "fill_rows": 0,
        }

    if history_complete is not True:
        return halted("MT5 order/deal history is not confirmed complete")
    if orders is None or deals is None:
        return halted("MT5 order/deal history data is unavailable")
    try:
        events = replay_journal(journal_path)
        observed_at_utc = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        reconciliation = reconcile_execution_history(
            events, orders, deals, observed_at_utc=observed_at_utc
        )
        if reconciliation["status"] != "recovered":
            return {
                "status": reconciliation["status"], "ready": False,
                "unresolved_local_request_ids": reconciliation["unresolved_local_request_ids"],
                "halt_reason": reconciliation["halt_reason"],
                "request_rows": 0, "fill_rows": 0,
            }
        for event in reconciliation["new_events"]:
            append_event(journal_path, event)
        final_events = replay_journal(journal_path)
        rebuilt = recover_mt5_demo_journal(final_events)
        if rebuilt["unresolved_local_request_ids"]:
            return {
                "status": "unresolved", "ready": False,
                "unresolved_local_request_ids": rebuilt["unresolved_local_request_ids"],
                "halt_reason": "journal replay still contains unresolved requests",
                "request_rows": 0, "fill_rows": 0,
            }
        counts = write_recovered_csvs(
            rebuilt, request_csv_path, fill_csv_path, exit_csv_path
        )
    except (MT5JournalError, OSError, TypeError) as exc:
        return halted(f"recovery gate failed closed: {exc}")

    return {
        "status": "ready", "ready": True,
        "unresolved_local_request_ids": [], "halt_reason": "",
        "request_rows": counts["request_rows"],
        "fill_rows": counts["fill_rows"],
    }
