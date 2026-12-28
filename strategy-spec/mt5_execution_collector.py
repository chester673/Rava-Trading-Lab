"""Fail-closed adapter for MT5 XAUUSD demo execution fills.

This module accepts already-captured MT5 deal events. It does not connect to
MT5, send orders, inspect credentials, or persist account identifiers.
"""
from __future__ import annotations

from typing import Any, Mapping
from datetime import datetime, timedelta, timezone
import math
import re

from execution_research import (
    ExecutionResearchError,
    normalize_execution_observation,
)


def _required_id(value: Any, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ExecutionResearchError(f"{field} must be a non-empty string or integer")
    result = str(value).strip()
    if not result:
        raise ExecutionResearchError(f"{field} must be a non-empty string or integer")
    return result


def _positive_price(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExecutionResearchError(f"{field} must be numeric")
    result = float(value)
    if result <= 0 or result != result or result in (float("inf"), float("-inf")):
        raise ExecutionResearchError(f"{field} must be a finite positive number")
    return result


MT5_REQUEST_CSV_FIELDS = (
    "request_time_utc", "broker", "account_type", "account_mode", "symbol",
    "side", "role", "bid", "ask", "volume_lots", "pip_size", "order_id",
    "session", "volatility_regime",
)

MT5_FILL_CSV_FIELDS_V1 = (
    "timestamp", "broker", "account_type", "account_mode", "symbol",
    "session", "side", "execution_type", "bid", "ask", "reference_price",
    "fill_price", "spread_price", "volume_lots", "pip_size",
    "volatility_regime", "deal_id", "order_id", "order_role",
    "request_time_utc", "deal_time_msc",
)

MT5_FILL_CSV_TIMESTAMP_FIELDS = (
    "deal_time_utc", "deal_server_utc_offset_seconds", "deal_time_utc_status",
)

MT5_FILL_CSV_FIELDS = MT5_FILL_CSV_FIELDS_V1 + MT5_FILL_CSV_TIMESTAMP_FIELDS


# Independent position exits are exported as a separate 20-column projection.
# Keep this ordered contract aligned with RavaCsvExitHeader in MQL5.
MT5_EXIT_CSV_FIELDS = (
    "timestamp", "broker", "account_type", "account_mode", "symbol",
    "position_id", "entry_local_request_id", "exit_local_request_id",
    "exit_order_id", "exit_deal_id", "deal_reason", "deal_reason_code",
    "position_side", "exit_side", "fill_price", "volume_lots",
    "deal_time_msc", "deal_time_utc", "deal_server_utc_offset_seconds",
    "deal_time_utc_status",
)


def _csv_text(row: Mapping[str, Any], field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ExecutionResearchError(f"{field} must be a non-empty CSV field")
    return value.strip()


def _csv_float(row: Mapping[str, Any], field: str) -> float:
    raw = _csv_text(row, field)
    try:
        value = float(raw)
    except ValueError as exc:
        raise ExecutionResearchError(f"{field} must be a numeric CSV value") from exc
    if not math.isfinite(value):
        raise ExecutionResearchError(f"{field} must be a finite CSV number")
    return value




def _csv_timestamp_provenance(
    row: Mapping[str, Any], deal_time_msc: int
) -> dict[str, str]:
    present = [field in row for field in MT5_FILL_CSV_TIMESTAMP_FIELDS]
    if any(present) and not all(present):
        raise ExecutionResearchError(
            "timestamp provenance columns must be supplied together"
        )
    if not any(present):
        # Legacy 21-column CSVs have no trustworthy execution UTC metadata.
        return {
            "deal_time_utc": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
        }

    deal_utc = row["deal_time_utc"]
    offset_raw = row["deal_server_utc_offset_seconds"]
    status = row["deal_time_utc_status"]
    if not all(isinstance(value, str) for value in (deal_utc, offset_raw, status)):
        raise ExecutionResearchError("timestamp provenance values must be CSV strings")

    if status == "unknown":
        if deal_utc != "" or offset_raw != "":
            raise ExecutionResearchError(
                "unknown deal timestamp must have empty UTC and offset fields"
            )
        return {
            "deal_time_utc": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
        }

    if status != "observed":
        raise ExecutionResearchError(
            "deal_time_utc_status must be observed or unknown"
        )
    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z",
        deal_utc,
    ):
        raise ExecutionResearchError("deal_time_utc must be canonical UTC")
    try:
        fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in deal_utc else "%Y-%m-%dT%H:%M:%SZ"
        parsed_utc = datetime.strptime(deal_utc, fmt).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ExecutionResearchError("deal_time_utc must be a valid UTC timestamp") from exc

    if not re.fullmatch(r"(?:0|-[1-9][0-9]*|[1-9][0-9]*)", offset_raw):
        raise ExecutionResearchError(
            "deal_server_utc_offset_seconds must be a canonical integer"
        )
    offset = int(offset_raw, 10)
    if abs(offset) > 14 * 60 * 60:
        raise ExecutionResearchError(
            "deal_server_utc_offset_seconds is outside the supported range"
        )

    seconds, remainder = divmod(deal_time_msc, 1000)
    if "." in deal_utc and remainder == 0:
        raise ExecutionResearchError(
            "deal_time_utc must omit a zero millisecond fraction"
        )
    try:
        expected = (
            datetime.fromtimestamp(seconds, tz=timezone.utc)
            + timedelta(milliseconds=remainder)
            - timedelta(seconds=offset)
        )
    except (OverflowError, OSError, ValueError) as exc:
        raise ExecutionResearchError(
            "deal_time_msc is outside the supported timestamp range"
        ) from exc
    timespec = "milliseconds" if remainder else "seconds"
    expected_text = expected.isoformat(timespec=timespec).replace("+00:00", "Z")
    actual_text = parsed_utc.isoformat(timespec=timespec).replace("+00:00", "Z")
    if actual_text != expected_text:
        raise ExecutionResearchError(
            "deal_time_utc does not match deal_time_msc and its observed offset"
        )
    return {
        "deal_time_utc": deal_utc,
        "deal_server_utc_offset_seconds": offset_raw,
        "deal_time_utc_status": "observed",
    }


def normalize_mt5_demo_csv_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one DictReader row from the EA fills CSV.

    The row must contain the original 21 fill columns. The three v2
    timestamp-provenance columns are optional only as a complete group, so
    legacy rows remain readable with execution UTC marked unknown. Numeric CSV
    strings are parsed explicitly, and reference/spread columns are checked
    against Bid/Ask so malformed or mismatched exports fail closed.
    """
    if not isinstance(row, Mapping):
        raise ExecutionResearchError("MT5 fill CSV row must be an object")

    missing = [field for field in MT5_FILL_CSV_FIELDS_V1 if field not in row]
    if missing:
        raise ExecutionResearchError(
            "missing required CSV field(s): " + ", ".join(missing)
        )

    role = _csv_text(row, "order_role")
    request_time = _csv_text(row, "request_time_utc")
    deal_time_msc_raw = row.get("deal_time_msc")
    if not isinstance(deal_time_msc_raw, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]*)", deal_time_msc_raw
    ):
        raise ExecutionResearchError("deal_time_msc must be a canonical non-negative integer")
    deal_time_msc = int(deal_time_msc_raw, 10)
    timestamp_provenance = _csv_timestamp_provenance(row, deal_time_msc)

    event = {
        "timestamp": _csv_text(row, "timestamp"),
        "broker": _csv_text(row, "broker"),
        "account_type": _csv_text(row, "account_type"),
        "account_mode": _csv_text(row, "account_mode"),
        "symbol": _csv_text(row, "symbol"),
        "session": _csv_text(row, "session"),
        "side": _csv_text(row, "side"),
        "execution_type": _csv_text(row, "execution_type"),
        "bid": _csv_float(row, "bid"),
        "ask": _csv_float(row, "ask"),
        "fill_price": _csv_float(row, "fill_price"),
        "volume_lots": _csv_float(row, "volume_lots"),
        "pip_size": _csv_float(row, "pip_size"),
        "volatility_regime": _csv_text(row, "volatility_regime"),
        "deal_id": _csv_text(row, "deal_id"),
        "order_id": _csv_text(row, "order_id"),
    }

    normalized = normalize_mt5_demo_fill(event)
    exported_reference = _csv_float(row, "reference_price")
    exported_spread = _csv_float(row, "spread_price")
    if not math.isclose(
        exported_reference, normalized["reference_price"],
        rel_tol=1e-12, abs_tol=1e-9,
    ):
        raise ExecutionResearchError(
            "reference_price does not match the executable-side Bid/Ask quote"
        )
    if not math.isclose(
        exported_spread, normalized["spread_price"],
        rel_tol=1e-12, abs_tol=1e-9,
    ):
        raise ExecutionResearchError("spread_price does not match ask minus bid")

    # The role and request timestamp remain correlation metadata. Keep execution
    # UTC provenance separately from the observation timestamp used by the
    # execution-research report; unknown execution UTC is never inferred.
    normalized.update(timestamp_provenance)
    _ = role, request_time
    return normalized



def normalize_mt5_demo_csv_batch(
    fill_rows: Any,
    request_rows: Any,
    *,
    completed_order_ids: Any = (),
) -> list[dict[str, Any]]:
    """Validate a batch of fill rows against their originating request rows.

    Duplicate deal IDs are rejected across the whole batch. Each fill must
    correlate to exactly one demo XAUUSD request and preserve its order
    metadata and pre-submission quote. Aggregate fills may not exceed the
    requested volume. Exact volume equality is required only for order IDs
    explicitly listed in completed_order_ids; omitted IDs are treated as
    potentially still in progress.
    """
    if isinstance(fill_rows, (str, bytes, Mapping)):
        raise ExecutionResearchError("fill_rows must be an iterable of CSV row objects")
    if isinstance(request_rows, (str, bytes, Mapping)):
        raise ExecutionResearchError("request_rows must be an iterable of CSV row objects")
    if isinstance(completed_order_ids, (str, bytes, Mapping)):
        raise ExecutionResearchError("completed_order_ids must be an iterable of order IDs")

    try:
        raw_fills = list(fill_rows)
        raw_requests = list(request_rows)
        completed = {_required_id(value, "completed_order_id")
                     for value in completed_order_ids}
    except TypeError as exc:
        raise ExecutionResearchError("batch inputs must be iterable") from exc

    requests: dict[str, dict[str, Any]] = {}
    for row in raw_requests:
        if not isinstance(row, Mapping):
            raise ExecutionResearchError("MT5 request CSV row must be an object")
        missing = [field for field in MT5_REQUEST_CSV_FIELDS if field not in row]
        if missing:
            raise ExecutionResearchError(
                "missing required request CSV field(s): " + ", ".join(missing)
            )
        order_id = _csv_text(row, "order_id")
        if order_id in requests:
            raise ExecutionResearchError(f"duplicate request order_id: {order_id}")
        account_mode = _csv_text(row, "account_mode").lower()
        if account_mode != "demo":
            raise ExecutionResearchError("MT5 batch accepts demo requests only")
        symbol = _csv_text(row, "symbol")
        if symbol != "XAUUSD":
            raise ExecutionResearchError("MT5 batch accepts exact XAUUSD requests only")
        side = _csv_text(row, "side").lower()
        if side not in ("buy", "sell"):
            raise ExecutionResearchError("request side must be buy or sell")
        bid = _csv_float(row, "bid")
        ask = _csv_float(row, "ask")
        if bid <= 0 or ask < bid:
            raise ExecutionResearchError("request Bid/Ask quote is invalid")
        volume = _csv_float(row, "volume_lots")
        pip_size = _csv_float(row, "pip_size")
        if volume <= 0:
            raise ExecutionResearchError("request volume_lots must be positive")
        if pip_size <= 0:
            raise ExecutionResearchError("request pip_size must be positive")

        requests[order_id] = {
            "request_time_utc": _csv_text(row, "request_time_utc"),
            "broker": _csv_text(row, "broker"),
            "account_type": _csv_text(row, "account_type"),
            "account_mode": account_mode,
            "symbol": symbol,
            "side": side,
            "role": _csv_text(row, "role"),
            "bid": bid,
            "ask": ask,
            "volume_lots": volume,
            "pip_size": pip_size,
            "session": _csv_text(row, "session"),
            "volatility_regime": _csv_text(row, "volatility_regime"),
        }

    unknown_completed = completed - set(requests)
    if unknown_completed:
        raise ExecutionResearchError(
            "completed_order_ids contain unknown order(s): "
            + ", ".join(sorted(unknown_completed))
        )

    observations: list[dict[str, Any]] = []
    seen_deals: set[str] = set()
    volume_by_order: dict[str, float] = {}
    for row in raw_fills:
        observation = normalize_mt5_demo_csv_row(row)
        deal_id = observation["source_deal_id"]
        if deal_id in seen_deals:
            raise ExecutionResearchError(f"duplicate deal_id: {deal_id}")
        seen_deals.add(deal_id)

        order_id = observation["source_order_id"]
        request = requests.get(order_id)
        if request is None:
            raise ExecutionResearchError(
                f"fill order_id {order_id} has no matching request"
            )

        comparisons = {
            "broker": observation["broker"],
            "account_type": observation["account_type"],
            "account_mode": observation["account_mode"],
            "symbol": observation["symbol"],
            "side": observation["side"],
            "session": observation["session"],
            "volatility_regime": observation["volatility_regime"],
            "timestamp_request": _csv_text(row, "request_time_utc"),
            "order_role": _csv_text(row, "order_role"),
        }
        expected = {
            "broker": request["broker"],
            "account_type": request["account_type"],
            "account_mode": request["account_mode"],
            "symbol": request["symbol"],
            "side": request["side"],
            "session": request["session"],
            "volatility_regime": request["volatility_regime"],
            "timestamp_request": request["request_time_utc"],
            "order_role": request["role"],
        }
        for field, value in comparisons.items():
            if value != expected[field]:
                raise ExecutionResearchError(
                    f"fill {deal_id} {field} does not match request {order_id}"
                )
        for field in ("bid", "ask"):
            fill_quote = _csv_float(row, field)
            if not math.isclose(
                fill_quote, request[field], rel_tol=1e-12, abs_tol=1e-9
            ):
                raise ExecutionResearchError(
                    f"fill {deal_id} {field} does not match request {order_id}"
                )
        if not math.isclose(
            observation["pip_size"], request["pip_size"],
            rel_tol=1e-12, abs_tol=1e-12,
        ):
            raise ExecutionResearchError(
                f"fill {deal_id} pip_size does not match request {order_id}"
            )

        volume_by_order[order_id] = (
            volume_by_order.get(order_id, 0.0) + observation["volume_lots"]
        )
        requested = request["volume_lots"]
        if volume_by_order[order_id] > requested and not math.isclose(
            volume_by_order[order_id], requested, rel_tol=1e-8, abs_tol=1e-8
        ):
            raise ExecutionResearchError(
                f"aggregate fill volume for order {order_id} exceeds requested volume"
            )
        observations.append(observation)

    for order_id in completed:
        actual = volume_by_order.get(order_id, 0.0)
        requested = requests[order_id]["volume_lots"]
        if not math.isclose(actual, requested, rel_tol=1e-8, abs_tol=1e-8):
            raise ExecutionResearchError(
                f"completed order {order_id} fill volume {actual} "
                f"does not match requested volume {requested}"
            )

    return observations

def normalize_mt5_demo_fill(event: Mapping[str, Any]) -> dict[str, Any]:
    """Convert one MT5 deal/fill event into the execution research contract.

    The executable-side reference is the submission Ask for buys and Bid for
    sells. Spread is recorded separately. Each partial deal must be supplied
    as a separate event with its own deal_id and actual fill volume.

    Only allow-listed research metadata is returned; account numbers,
    passwords, tokens, server login details and arbitrary input fields are
    never copied into the normalized record.
    """
    if not isinstance(event, Mapping):
        raise ExecutionResearchError("MT5 fill event must be an object")

    account_mode = event.get("account_mode")
    if not isinstance(account_mode, str) or account_mode.strip().lower() != "demo":
        raise ExecutionResearchError("MT5 collector accepts demo accounts only")

    symbol = event.get("symbol")
    if not isinstance(symbol, str) or symbol.strip() != "XAUUSD":
        raise ExecutionResearchError("MT5 collector accepts the exact XAUUSD symbol only")

    side = event.get("side")
    if not isinstance(side, str) or side.strip().lower() not in ("buy", "sell"):
        raise ExecutionResearchError("side must be buy or sell")
    side = side.strip().lower()

    bid = _positive_price(event.get("bid"), "bid")
    ask = _positive_price(event.get("ask"), "ask")
    if ask < bid:
        raise ExecutionResearchError("ask must be greater than or equal to bid")

    reference_price = ask if side == "buy" else bid
    spread_price = ask - bid

    observation = normalize_execution_observation({
        "broker": event.get("broker"),
        "account_type": event.get("account_type"),
        "symbol": "XAUUSD",
        "session": event.get("session"),
        "side": side,
        "execution_type": event.get("execution_type"),
        "timestamp": event.get("timestamp"),
        "reference_price": reference_price,
        "fill_price": event.get("fill_price"),
        "spread_price": spread_price,
        "volume_lots": event.get("volume_lots"),
        "pip_size": event.get("pip_size"),
        "volatility_regime": event.get("volatility_regime", "unspecified"),
    })

    observation.update({
        "account_mode": "demo",
        "source_deal_id": _required_id(event.get("deal_id"), "deal_id"),
        "source_order_id": _required_id(event.get("order_id"), "order_id"),
    })
    return observation
