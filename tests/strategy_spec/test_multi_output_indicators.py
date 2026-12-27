import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from indicator_engine import IndicatorDefinitionError, compute_indicator_series
from evaluator import EvalStatus, EvaluationContext, evaluate_expression


def bars_from_closes(closes):
    return [
        {"open": value, "high": value + 1, "low": value - 1,
         "close": value, "volume": (index + 1) * 100}
        for index, value in enumerate(closes)
    ]


class MultiOutputIndicatorTests(unittest.TestCase):
    def test_macd_exposes_line_signal_and_histogram_under_one_id(self):
        result = compute_indicator_series(
            [{"id": "macd", "type": "macd", "parameters": {
                "fast_period": 2, "slow_period": 3, "signal_period": 2
            }}],
            bars_from_closes([1, 2, 3, 4, 5, 6]),
        )
        self.assertEqual(len(result), 6)
        self.assertEqual(set(result[-1]["macd"]), {"macd", "signal", "histogram"})
        self.assertAlmostEqual(result[2]["macd"]["macd"], 0.5)
        self.assertIsNone(result[2]["macd"]["signal"])
        self.assertAlmostEqual(result[3]["macd"]["macd"], 0.5)
        self.assertAlmostEqual(result[3]["macd"]["signal"], 0.5)
        self.assertAlmostEqual(result[3]["macd"]["histogram"], 0.0)

    def test_macd_warmup_is_unavailable_until_slow_and_signal_periods_finish(self):
        result = compute_indicator_series(
            [{"id": "m", "type": "macd", "parameters": {
                "fast_period": 2, "slow_period": 4, "signal_period": 3
            }}],
            bars_from_closes([1, 2, 3, 4, 5, 6]),
        )
        self.assertIsNone(result[2]["m"]["macd"])
        self.assertIsNone(result[3]["m"]["signal"])
        self.assertIsNone(result[4]["m"]["histogram"])
        self.assertIsNotNone(result[5]["m"]["signal"])
        self.assertIsNotNone(result[5]["m"]["histogram"])

    def test_macd_rejects_fast_period_not_less_than_slow_period(self):
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(
                [{"id": "m", "type": "macd", "parameters": {
                    "fast_period": 4, "slow_period": 4, "signal_period": 2
                }}],
                bars_from_closes([1, 2, 3, 4, 5]),
            )

    def test_macd_uses_configured_source(self):
        bars = bars_from_closes([1, 2, 3, 4, 5])
        for bar in bars:
            bar["open"] = 100
        result = compute_indicator_series(
            [{"id": "m", "type": "macd", "parameters": {
                "fast_period": 1, "slow_period": 2, "signal_period": 1,
                "source": "open"
            }}],
            bars,
        )
        self.assertEqual(result[-1]["m"]["macd"], 0.0)

    def test_bollinger_bands_exposes_five_outputs(self):
        result = compute_indicator_series(
            [{"id": "bb", "type": "bollinger_bands", "parameters": {
                "period": 3, "deviation": 2
            }}],
            bars_from_closes([1, 2, 3]),
        )
        output = result[-1]["bb"]
        self.assertEqual(
            set(output),
            {"middle", "upper", "lower", "bandwidth", "percent_b"},
        )
        sigma = math.sqrt(2.0 / 3.0)
        self.assertAlmostEqual(output["middle"], 2.0)
        self.assertAlmostEqual(output["upper"], 2.0 + 2.0 * sigma)
        self.assertAlmostEqual(output["lower"], 2.0 - 2.0 * sigma)
        self.assertAlmostEqual(output["bandwidth"], (4.0 * sigma / 2.0) * 100.0)
        self.assertAlmostEqual(output["percent_b"], (1.0 + 2.0 * sigma) / (4.0 * sigma))

    def test_bollinger_bands_respects_warmup_and_configured_source(self):
        bars = bars_from_closes([1, 2, 3, 4])
        for bar in bars:
            bar["open"] = 10
        result = compute_indicator_series(
            [{"id": "bb", "type": "bollinger_bands", "parameters": {
                "period": 3, "deviation": 2, "source": "open"
            }}],
            bars,
        )
        self.assertTrue(all(value is None for value in result[1]["bb"].values()))
        self.assertEqual(result[-1]["bb"]["middle"], 10.0)
        self.assertEqual(result[-1]["bb"]["bandwidth"], 0.0)
        self.assertIsNone(result[-1]["bb"]["percent_b"])

    def test_bollinger_zero_middle_makes_bandwidth_unavailable(self):
        bars = bars_from_closes([-1, 0, 1])
        for bar in bars:
            bar["open"] = 0
            bar["high"] = 1
            bar["low"] = -1
        result = compute_indicator_series(
            [{"id": "bb", "type": "bollinger_bands", "parameters": {
                "period": 3, "deviation": 2, "source": "open"
            }}],
            bars,
        )
        self.assertEqual(result[-1]["bb"]["middle"], 0.0)
        self.assertIsNone(result[-1]["bb"]["bandwidth"])

    def test_bollinger_requires_positive_deviation(self):
        with self.assertRaises(IndicatorDefinitionError):
            compute_indicator_series(
                [{"id": "bb", "type": "bollinger_bands", "parameters": {
                    "period": 3, "deviation": 0
                }}],
                bars_from_closes([1, 2, 3]),
            )

    def test_named_macd_output_is_consumable_by_expression_evaluator(self):
        bars = bars_from_closes([1, 2, 3, 4, 5])
        snapshots = compute_indicator_series(
            [{"id": "macd", "type": "macd", "parameters": {
                "fast_period": 2, "slow_period": 3, "signal_period": 2
            }}],
            bars,
        )
        context = EvaluationContext(
            current_bar=bars[-1],
            previous_bar=bars[-2],
            current_indicators=snapshots[-1],
            previous_indicators=snapshots[-2],
        )
        result = evaluate_expression(
            {"type": "indicator", "indicator_id": "macd", "output": "histogram"},
            context,
        )
        self.assertIs(result.status, EvalStatus.AVAILABLE)
        self.assertAlmostEqual(result.value, 0.0)

    def test_multi_output_values_are_finite_or_unavailable(self):
        result = compute_indicator_series(
            [
                {"id": "m", "type": "macd", "parameters": {
                    "fast_period": 1, "slow_period": 2, "signal_period": 1
                }},
                {"id": "bb", "type": "bollinger_bands", "parameters": {
                    "period": 2, "deviation": 2
                }},
            ],
            bars_from_closes([1, 2, 3, 4]),
        )
        for snapshot in result:
            for outputs in snapshot.values():
                for value in outputs.values():
                    self.assertTrue(value is None or math.isfinite(value))


if __name__ == "__main__":
    unittest.main()
