"""Deterministic indicator calculations over chronological, completed OHLCV bars.

Input bars must be ordered oldest to newest. One output snapshot is returned
per input bar, so callers can feed adjacent snapshots to the expression evaluator.
Warm-up or mathematically undefined outputs are represented by None.
"""
from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any


class IndicatorDefinitionError(ValueError):
    """Raised for invalid indicator definitions or malformed market bars."""


_SUPPORTED = {"sma", "ema", "rsi", "atr", "volume_sma", "macd", "bollinger_bands"}
_DEFAULT_SOURCE = {
    "sma": "close", "ema": "close", "rsi": "close",
    "volume_sma": "volume", "macd": "close", "bollinger_bands": "close",
}
_VALID_SOURCES = {"open", "high", "low", "close", "volume", "hl2", "hlc3", "ohlc4"}


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IndicatorDefinitionError(f"{label} must be numeric")
    result = float(value)
    if not math.isfinite(result):
        raise IndicatorDefinitionError(f"{label} must be finite")
    return result


def _source_value(bar: Mapping[str, Any], source: str, index: int) -> float:
    if source in ("open", "high", "low", "close", "volume"):
        if source not in bar:
            raise IndicatorDefinitionError(f"bar {index} is missing {source}")
        value = _number(bar[source], f"bar {index} {source}")
        if source == "volume" and value < 0:
            raise IndicatorDefinitionError(f"bar {index} volume cannot be negative")
        return value

    fields = {
        "hl2": ("high", "low"),
        "hlc3": ("high", "low", "close"),
        "ohlc4": ("open", "high", "low", "close"),
    }[source]
    values = [_number(bar.get(field), f"bar {index} {field}") for field in fields]
    return sum(values) / len(values)


def _period(parameters: Mapping[str, Any], indicator_id: str) -> int:
    value = parameters.get("period")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise IndicatorDefinitionError(f"indicator {indicator_id} requires integer period >= 1")
    return value


def _sma(values: list[float], period: int) -> list[float | None]:
    result: list[float | None] = [None] * len(values)
    rolling_sum = 0.0
    for index, value in enumerate(values):
        rolling_sum += value
        if index >= period:
            rolling_sum -= values[index - period]
        if index >= period - 1:
            result[index] = rolling_sum / period
    return result


def _ema(values: list[float], period: int) -> list[float | None]:
    result: list[float | None] = [None] * len(values)
    if len(values) < period:
        return result
    seed = sum(values[:period]) / period
    result[period - 1] = seed
    alpha = 2.0 / (period + 1.0)
    previous = seed
    for index in range(period, len(values)):
        previous = alpha * values[index] + (1.0 - alpha) * previous
        result[index] = previous
    return result


def _rsi(values: list[float], period: int) -> list[float | None]:
    result: list[float | None] = [None] * len(values)
    if len(values) <= period:
        return result

    gains: list[float] = []
    losses: list[float] = []
    for index in range(1, len(values)):
        change = values[index] - values[index - 1]
        gains.append(max(change, 0.0))
        losses.append(max(-change, 0.0))

    average_gain = sum(gains[:period]) / period
    average_loss = sum(losses[:period]) / period

    def value(gain: float, loss: float) -> float:
        if gain == 0.0 and loss == 0.0:
            return 50.0
        if loss == 0.0:
            return 100.0
        if gain == 0.0:
            return 0.0
        relative_strength = gain / loss
        return 100.0 - (100.0 / (1.0 + relative_strength))

    result[period] = value(average_gain, average_loss)
    for index in range(period + 1, len(values)):
        gain = gains[index - 1]
        loss = losses[index - 1]
        average_gain = ((period - 1) * average_gain + gain) / period
        average_loss = ((period - 1) * average_loss + loss) / period
        result[index] = value(average_gain, average_loss)
    return result


def _atr(bars: Sequence[Mapping[str, Any]], period: int) -> list[float | None]:
    result: list[float | None] = [None] * len(bars)
    true_ranges: list[float] = []
    previous_close: float | None = None

    for index, bar in enumerate(bars):
        high = _number(bar.get("high"), f"bar {index} high")
        low = _number(bar.get("low"), f"bar {index} low")
        close = _number(bar.get("close"), f"bar {index} close")
        if high < low:
            raise IndicatorDefinitionError(f"bar {index} high cannot be below low")
        if previous_close is None:
            true_range = high - low
        else:
            true_range = max(high - low, abs(high - previous_close), abs(low - previous_close))
        true_ranges.append(true_range)
        previous_close = close

    if len(true_ranges) < period:
        return result
    average = sum(true_ranges[:period]) / period
    result[period - 1] = average
    for index in range(period, len(true_ranges)):
        average = ((period - 1) * average + true_ranges[index]) / period
        result[index] = average
    return result


def _macd(
    values: list[float], fast_period: int, slow_period: int, signal_period: int
) -> list[dict[str, float | None]]:
    fast = _ema(values, fast_period)
    slow = _ema(values, slow_period)
    macd_values: list[float | None] = [
        None if fast_value is None or slow_value is None else fast_value - slow_value
        for fast_value, slow_value in zip(fast, slow)
    ]

    signal: list[float | None] = [None] * len(values)
    available = [(index, value) for index, value in enumerate(macd_values) if value is not None]
    if len(available) >= signal_period:
        seed_items = available[:signal_period]
        previous = sum(value for _, value in seed_items) / signal_period
        signal[seed_items[-1][0]] = previous
        alpha = 2.0 / (signal_period + 1.0)
        for index, value in available[signal_period:]:
            previous = alpha * value + (1.0 - alpha) * previous
            signal[index] = previous

    outputs: list[dict[str, float | None]] = []
    for macd_value, signal_value in zip(macd_values, signal):
        histogram = (
            None if macd_value is None or signal_value is None
            else macd_value - signal_value
        )
        outputs.append({
            "macd": macd_value,
            "signal": signal_value,
            "histogram": histogram,
        })
    return outputs


def _bollinger_bands(
    values: list[float], period: int, deviation: float
) -> list[dict[str, float | None]]:
    outputs: list[dict[str, float | None]] = []
    for index in range(len(values)):
        if index < period - 1:
            outputs.append({
                "middle": None, "upper": None, "lower": None,
                "bandwidth": None, "percent_b": None,
            })
            continue

        window = values[index - period + 1:index + 1]
        middle = sum(window) / period
        variance = sum((value - middle) ** 2 for value in window) / period
        standard_deviation = math.sqrt(variance)
        upper = middle + deviation * standard_deviation
        lower = middle - deviation * standard_deviation
        width = upper - lower
        bandwidth = None if middle == 0.0 else 100.0 * width / abs(middle)
        percent_b = None if width == 0.0 else (values[index] - lower) / width
        outputs.append({
            "middle": middle,
            "upper": upper,
            "lower": lower,
            "bandwidth": bandwidth,
            "percent_b": percent_b,
        })
    return outputs


def compute_indicator_series(
    definitions: Sequence[Mapping[str, Any]],
    bars: Sequence[Mapping[str, Any]],
) -> list[dict[str, dict[str, float | None]]]:
    """Compute configured indicator snapshots for oldest-to-newest completed bars.

    Simple indicators expose {"value": number_or_none}. MACD exposes
    macd/signal/histogram. Bollinger Bands exposes middle/upper/lower/bandwidth/
    percent_b. Every declared output key is present from the first bar, with
    None used for warm-up and mathematically undefined values.
    """
    if not isinstance(definitions, Sequence) or isinstance(definitions, (str, bytes)):
        raise IndicatorDefinitionError("definitions must be a sequence")
    if not isinstance(bars, Sequence) or isinstance(bars, (str, bytes)):
        raise IndicatorDefinitionError("bars must be a chronological sequence")

    snapshots: list[dict[str, dict[str, float | None]]] = [{} for _ in bars]
    seen_ids: set[str] = set()

    for index, bar in enumerate(bars):
        if not isinstance(bar, Mapping):
            raise IndicatorDefinitionError(f"bar {index} must be an object")

    for definition in definitions:
        if not isinstance(definition, Mapping):
            raise IndicatorDefinitionError("each indicator definition must be an object")
        indicator_id = definition.get("id")
        indicator_type = definition.get("type")
        parameters = definition.get("parameters", {})
        if not isinstance(indicator_id, str) or not indicator_id:
            raise IndicatorDefinitionError("indicator id must be a non-empty string")
        if indicator_id in seen_ids:
            raise IndicatorDefinitionError(f"duplicate indicator id: {indicator_id}")
        seen_ids.add(indicator_id)
        if indicator_type not in _SUPPORTED:
            raise IndicatorDefinitionError(f"unsupported indicator type: {indicator_type}")
        if not isinstance(parameters, Mapping):
            raise IndicatorDefinitionError(f"parameters for {indicator_id} must be an object")

        if indicator_type == "atr":
            period = _period(parameters, indicator_id)
            outputs = [{"value": value} for value in _atr(bars, period)]
        else:
            source = parameters.get("source", _DEFAULT_SOURCE[indicator_type])
            if source not in _VALID_SOURCES:
                raise IndicatorDefinitionError(f"unsupported source for {indicator_id}: {source}")
            source_values = [
                _source_value(bar, source, index) for index, bar in enumerate(bars)
            ]

            if indicator_type == "macd":
                fast_period = parameters.get("fast_period")
                slow_period = parameters.get("slow_period")
                signal_period = parameters.get("signal_period")
                for name, value in (
                    ("fast_period", fast_period),
                    ("slow_period", slow_period),
                    ("signal_period", signal_period),
                ):
                    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                        raise IndicatorDefinitionError(
                            f"indicator {indicator_id} requires integer {name} >= 1"
                        )
                if fast_period >= slow_period:
                    raise IndicatorDefinitionError(
                        f"indicator {indicator_id} requires fast_period < slow_period"
                    )
                outputs = _macd(source_values, fast_period, slow_period, signal_period)

            elif indicator_type == "bollinger_bands":
                period = _period(parameters, indicator_id)
                deviation = _number(parameters.get("deviation", 2.0), f"indicator {indicator_id} deviation")
                if deviation <= 0.0:
                    raise IndicatorDefinitionError(
                        f"indicator {indicator_id} requires deviation > 0"
                    )
                outputs = _bollinger_bands(source_values, period, deviation)

            else:
                period = _period(parameters, indicator_id)
                if indicator_type in ("sma", "volume_sma"):
                    values = _sma(source_values, period)
                elif indicator_type == "ema":
                    values = _ema(source_values, period)
                else:
                    values = _rsi(source_values, period)
                outputs = [{"value": value} for value in values]

        for index, output_map in enumerate(outputs):
            snapshots[index][indicator_id] = output_map

    return snapshots
