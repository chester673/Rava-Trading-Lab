"""Fail-closed replay of the MT5 demo collector's append-only journal.

The journal is the durable source of truth. CSV request/fill files are exports
that can be regenerated from this replay result after an interrupted process.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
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


def recover_mt5_demo_journal(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Replay journal events into canonical request/fill CSV rows.

    Event types:
      REQUEST_PREPARED: durable quote + request metadata, written before send.
      ORDER_ACCEPTED: broker order ID returned by MT5.
      ORDER_RECOVERED: order ID reconciled after restart by exact client tag.
      FILL_CAPTURED: one durable event per deal/partial fill.
      ORDER_FINALIZED: order lifecycle is known to have ended.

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

    for row in raw_rows:
        if not isinstance(row, Mapping):
            raise MT5JournalError("journal row must be an object")
        missing = [field for field in MT5_JOURNAL_FIELDS if field not in row]
        if missing:
            raise MT5JournalError("missing journal field(s): " + ", ".join(missing))

        event_id = _text(row, "event_id")
        fingerprint = tuple((field, row.get(field)) for field in MT5_JOURNAL_FIELDS)
        if event_id in events:
            if events[event_id] != fingerprint:
                raise MT5JournalError(f"conflicting duplicate event_id: {event_id}")
            continue
        events[event_id] = fingerprint

        event_type = _text(row, "event_type")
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
                "order_id": "",
            }
            continue

        if event_type not in (
            "ORDER_ACCEPTED", "ORDER_RECOVERED", "FILL_CAPTURED", "ORDER_FINALIZED"
        ):
            raise MT5JournalError(f"unsupported event_type: {event_type}")

        request = prepared.get(local_id)
        if request is None:
            raise MT5JournalError(
                f"{event_type} references unknown local_request_id: {local_id}"
            )

        if event_type in ("ORDER_ACCEPTED", "ORDER_RECOVERED"):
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

        if event_type == "FILL_CAPTURED":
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

            fill_rows.append({
                "timestamp": _text(row, "event_time_utc"),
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
            })
            continue

        if event_type == "ORDER_FINALIZED":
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
        "completed_order_ids": finalized,
        "unresolved_local_request_ids": unresolved,
    }


# Binary JSONL framing: 8 hex payload-length bytes, ':', SHA-256 hex,
# ':', UTF-8 JSON envelope, '\\n'. The envelope carries an explicit version.
_JOURNAL_SCHEMA_VERSION = 1
_JOURNAL_HEADER_SIZE = 8 + 1 + 64 + 1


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
    for record in existing:
        if _text(record, "event_id") == event_id:
            if dict(record) == dict(event):
                return
            raise MT5JournalError(f"conflicting duplicate event_id: {event_id}")

    envelope = {
        "schema_version": _JOURNAL_SCHEMA_VERSION,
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
    record = header + payload + b"\\n"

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
        if raw[payload_end:payload_end + 1] != b"\\n":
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
        if envelope.get("schema_version") != _JOURNAL_SCHEMA_VERSION:
            raise MT5JournalError("unsupported journal schema_version")
        event = envelope.get("event")
        if not isinstance(event, dict):
            raise MT5JournalError("journal event payload must be an object")
        _text(event, "event_id")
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
