"""Broker-specific execution slippage measurement and research.

The module analyzes observed execution records only. It does not connect to a
broker, infer pip size, store credentials, or change live/backtest settings.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean, median
from typing import Any, Iterable, Mapping


class ExecutionResearchError(ValueError):
    """Raised when execution observations or research selections are invalid."""


_GROUP_FIELDS = (
    "broker", "account_type", "symbol", "session", "side",
    "execution_type", "volatility_regime", "pip_size",
)

_STATISTICS = {
    "mean": "mean_adverse_slippage_price",
    "median": "median_adverse_slippage_price",
    "p90": "p90_adverse_slippage_price",
    "p95": "p95_adverse_slippage_price",
    "max": "max_adverse_slippage_price",
}


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExecutionResearchError(f"{field} must be a non-empty string")
    return value.strip()


def _number(value: Any, field: str, *, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExecutionResearchError(f"{field} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise ExecutionResearchError(f"{field} must be finite")
    if result < 0 or (positive and result <= 0):
        qualifier = "positive" if positive else "non-negative"
        raise ExecutionResearchError(f"{field} must be {qualifier}")
    return result


def _utc_timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExecutionResearchError("timestamp must be a timezone-aware ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ExecutionResearchError("timestamp must be a valid ISO-8601 value") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ExecutionResearchError("timestamp must include a timezone offset")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_execution_observation(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one execution fill and derive signed/adverse slippage.

    reference_price is the executable-side reference available when the order
    was submitted (Ask for buy, Bid for sell). Spread is recorded separately
    and is therefore not included in the slippage calculation. A partial fill
    should be represented as its own observation.
    """
    if not isinstance(record, Mapping):
        raise ExecutionResearchError("execution observation must be an object")

    broker = _text(record.get("broker"), "broker")
    account_type = _text(record.get("account_type"), "account_type")
    symbol = _text(record.get("symbol"), "symbol").upper()
    session = _text(record.get("session"), "session")
    side = _text(record.get("side"), "side").lower()
    if side not in ("buy", "sell"):
        raise ExecutionResearchError("side must be buy or sell")
    execution_type = _text(record.get("execution_type"), "execution_type").lower()
    volatility_regime = _text(record.get("volatility_regime", "unspecified"), "volatility_regime")
    timestamp = _utc_timestamp(record.get("timestamp"))

    reference_price = _number(record.get("reference_price"), "reference_price", positive=True)
    fill_price = _number(record.get("fill_price"), "fill_price", positive=True)
    spread_price = _number(record.get("spread_price"), "spread_price")
    volume_lots = _number(record.get("volume_lots"), "volume_lots", positive=True)
    pip_size = _number(record.get("pip_size"), "pip_size", positive=True)

    direction = 1.0 if side == "buy" else -1.0
    signed_slippage = (fill_price - reference_price) * direction
    if abs(signed_slippage) < 1e-12:
        signed_slippage = 0.0
    adverse = max(0.0, signed_slippage)
    improvement = max(0.0, -signed_slippage)

    return {
        "broker": broker,
        "account_type": account_type,
        "symbol": symbol,
        "session": session,
        "side": side,
        "execution_type": execution_type,
        "volatility_regime": volatility_regime,
        "timestamp": timestamp,
        "reference_price": reference_price,
        "fill_price": fill_price,
        "spread_price": spread_price,
        "volume_lots": volume_lots,
        "pip_size": pip_size,
        "signed_slippage_price": signed_slippage,
        "adverse_slippage_price": adverse,
        "price_improvement_price": improvement,
        "signed_slippage_pips": signed_slippage / pip_size,
        "adverse_slippage_pips": adverse / pip_size,
        "price_improvement_pips": improvement / pip_size,
    }


def _percentile(values: list[float], percentile: float) -> float:
    """Linear-interpolated percentile."""
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile / 100.0
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def analyze_execution_observations(
    observations: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    """Return descriptive execution statistics for independent broker cohorts.

    Cohorts are separated by broker, account type, symbol, session, side,
    execution type, volatility regime and pip size. No universal slippage
    assumption is selected by this analysis.
    """
    if isinstance(observations, (str, bytes, Mapping)):
        raise ExecutionResearchError("observations must be an iterable of records")

    normalized = [normalize_execution_observation(item) for item in observations]
    if not normalized:
        raise ExecutionResearchError("at least one execution observation is required")

    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for item in normalized:
        key = tuple(item[field] for field in _GROUP_FIELDS)
        grouped[key].append(item)

    groups = []
    for key in sorted(grouped, key=lambda value: tuple(str(part) for part in value)):
        records = grouped[key]
        signed = [item["signed_slippage_price"] for item in records]
        adverse = [item["adverse_slippage_price"] for item in records]
        improvements = [item["price_improvement_price"] for item in records]
        signed_pips = [item["signed_slippage_pips"] for item in records]
        adverse_pips = [item["adverse_slippage_pips"] for item in records]
        favorable_count = sum(value < 0 for value in signed)
        adverse_count = sum(value > 0 for value in signed)
        group = {field: value for field, value in zip(_GROUP_FIELDS, key)}
        group.update({
            "sample_count": len(records),
            "mean_signed_slippage_price": mean(signed),
            "median_signed_slippage_price": median(signed),
            "mean_adverse_slippage_price": mean(adverse),
            "median_adverse_slippage_price": median(adverse),
            "p90_adverse_slippage_price": _percentile(adverse, 90),
            "p95_adverse_slippage_price": _percentile(adverse, 95),
            "max_adverse_slippage_price": max(adverse),
            "mean_adverse_slippage_pips": mean(adverse_pips),
            "median_adverse_slippage_pips": median(adverse_pips),
            "p90_adverse_slippage_pips": _percentile(adverse_pips, 90),
            "p95_adverse_slippage_pips": _percentile(adverse_pips, 95),
            "max_adverse_slippage_pips": max(adverse_pips),
            "mean_signed_slippage_pips": mean(signed_pips),
            "mean_price_improvement_price": mean(improvements),
            "favorable_fill_count": favorable_count,
            "adverse_fill_count": adverse_count,
            "favorable_fill_rate_percent": favorable_count / len(records) * 100.0,
            "adverse_fill_rate_percent": adverse_count / len(records) * 100.0,
            "mean_spread_price": mean(item["spread_price"] for item in records),
            "mean_volume_lots": mean(item["volume_lots"] for item in records),
            "first_observation_time": min(item["timestamp"] for item in records),
            "last_observation_time": max(item["timestamp"] for item in records),
        })
        groups.append(group)

    return {
        "observation_count": len(normalized),
        "group_count": len(groups),
        "grouping_dimensions": list(_GROUP_FIELDS),
        "groups": groups,
        "slippage_policy": (
            "Observed signed slippage is retained; adverse slippage is floored at zero. "
            "No default or universal broker assumption is selected."
        ),
    }


def select_slippage_assumption(
    report: Mapping[str, Any],
    *,
    statistic: str,
    filters: Mapping[str, Any] | None = None,
) -> float:
    """Select an explicit adverse-slippage statistic from exactly one cohort.

    The returned value is in the cohort's raw price units. Select the buy
    cohort for BacktestCostModel.buy_slippage_price_per_side and the sell
    cohort for BacktestCostModel.sell_slippage_price_per_side. The caller must
    explicitly choose the statistic and cohort filters. The legacy symmetric
    field remains a fallback only when directional estimates are not supplied.
    """
    if statistic not in _STATISTICS:
        raise ExecutionResearchError("statistic must be one of: " + ", ".join(_STATISTICS))
    if not isinstance(report, Mapping) or not isinstance(report.get("groups"), list):
        raise ExecutionResearchError("report must be an execution analysis report")
    if filters is None:
        filters = {}
    if not isinstance(filters, Mapping):
        raise ExecutionResearchError("filters must be an object")
    unknown = set(filters) - set(_GROUP_FIELDS)
    if unknown:
        raise ExecutionResearchError("unknown cohort filter(s): " + ", ".join(sorted(unknown)))

    matches = [
        group for group in report["groups"]
        if all(group.get(field) == value for field, value in filters.items())
    ]
    if len(matches) != 1:
        raise ExecutionResearchError(
            f"selection must identify exactly one cohort; matched {len(matches)}"
        )
    value = matches[0].get(_STATISTICS[statistic])
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ExecutionResearchError("selected slippage statistic is unavailable")
    return float(value)
