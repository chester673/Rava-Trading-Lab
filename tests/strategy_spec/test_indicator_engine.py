import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from indicator_engine import (
    IndicatorDefinitionError,
    compute_indicator_series,
)


def bars_from_closes(closes):
    return [
        {"open": value, "high": value + 1, "low": value - 1,
         "close": value, "volume": (index + 1) * 100}
        for index, value in enumerate(closes)
    ]


class IndicatorEngineTests(unittest.TestCase):
    def test_sma_uses_simple_rolling_mean_and_warmup(self):
        result = compute_indicator_series(
            [{"id": "sma3", "type": "sma", "parameters": {"period": 3}}],
            bars_from_closes([1, 2, 3, 4]),
        )
        self.assertEqual([row["sma3"]["value"] for row in result], [None, None, 2.0, 3.0])

    def test_ema_is_seeded_by_first_period_sma(self):
        result = compute_indicator_series(
            [{"id": "ema3", "type": "ema", "parameters": {"period": 3}}],
            bars_from_closes([1, 2, 3, 4]),
        )
        values = [row["ema3"]["value"] for row in result]
        self.assertEqual(values[:3], [None, None, 2.0])
        self.assertAlmostEqual(values[3], 3.0)

    def test_rsi_uses_wilder_smoothing_and_requires_period_plus_one_closes(self):
        result = compute_indicator_series(
            [{"id": "rsi3", "type": "rsi", "parameters": {"period": 3}}],
            bars_from_closes([1, 2, 3, 2, 1]),
        )
        values = [row["rsi3"]["value"] for row in result]
        self.assertEqual(values[:3], [None, None, None])
        self.assertAlmostEqual(values[3], 66.6666666667)
        self.assertAlmostEqual(values[4], 44.4444444444)

    def test_rsi_handles_flat_and_one_directional_series(self):
        flat = compute_indicator_series(
            [{"id": "r", "type": "rsi", "parameters": {"period": 2}}],
            bars_from_closes([5, 5, 5]),
        )
        rising = compute_indicator_series(
            [{"id": "r", "type": "rsi", "parameters": {"period": 2}}],
            bars_from_closes([1, 2, 3]),
        )
        falling = compute_indicator_series(
            [{"id": "r", "type": "rsi", "parameters": {"period": 2}}],
            bars_from_closes([3, 2, 1]),
        )
        self.assertEqual(flat[-1]["r"]["value"], 50.0)
        self.assertEqual(rising[-1]["r"]["value"], 100.0)
        self.assertEqual(falling[-1]["r"]["value"], 0.0)

    def test_atr_uses_true_range_and_wilder_smoothing(self):
        bars = [
            {"open": 9, "high": 11, "low": 9, "close": 10, "volume": 1},
            {"open": 10, "high": 12, "low": 10, "close": 11, "volume": 1},
            {"open": 11, "high": 13, "low": 11, "close": 12, "volume": 1},
            {"open": 12, "high": 14, "low": 12, "close": 13, "volume": 1},
        ]
        result = compute_indicator_series(
            [{"id": "atr", "type": "atr", "parameters": {"period": 3}}],
            bars,
        )
        values = [row["atr"]["value"] for row in result]
        self.assertEqual(values[:2], [None, None])
        self.assertEqual(values[2:], [2.0, 2.0])

    def test_volume_sma_uses_volume_source(self):
        result = compute_indicator_series(
            [{"id": "vsma", "type": "volume_sma", "parameters": {"period": 2}}],
            bars_from_closes([10, 20, 30]),
        )
        self.assertEqual([row["vsma"]["value"] for row in result], [None, 150.0, 250.0])

    def test_outputs_are_aligned_one_to_one_with_input_bars(self):
        bars = bars_from_closes([10, 11, 12, 13])
        result = compute_indicator_series(
            [{"id": "s", "type": "sma", "parameters": {"period": 2}}],
            bars,
        )
        self.assertEqual(len(result), len(bars))
        self.assertEqual(set(result[0]), {"s"})

    def test_duplicate_ids_are_rejected(self):
        definitions = [
            {"id": "same", "type": "sma", "parameters": {"period": 2}},
            {"id": "same", "type": "ema", "parameters": {"period": 2}},
        ]
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(definitions, bars_from_closes([1, 2, 3]))

    def test_unsupported_indicator_is_rejected_explicitly(self):
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(
                [{"id": "macd", "type": "macd", "parameters": {"fast_period": 12}}],
                bars_from_closes([1, 2, 3]),
            )

    def test_invalid_period_and_non_finite_market_data_are_rejected(self):
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(
                [{"id": "s", "type": "sma", "parameters": {"period": 0}}],
                bars_from_closes([1, 2, 3]),
            )
        invalid_bars = bars_from_closes([1, 2, 3])
        invalid_bars[1]["close"] = math.nan
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(
                [{"id": "s", "type": "sma", "parameters": {"period": 2}}],
                invalid_bars,
            )


if __name__ == "__main__":
    unittest.main()
