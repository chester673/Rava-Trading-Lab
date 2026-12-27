import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from backtest_costs import BacktestCostModel
from backtest_engine import BacktestEngineError
from validation import run_out_of_sample_validation


def bar(minute, open_, high, low, close):
    return {
        "symbol": "XAUUSD", "timeframe": "M5",
        "timestamp": f"2026-12-27T10:{minute:02d}:00Z",
        "open": open_, "high": high, "low": low, "close": close,
        "volume": 1000, "is_closed": True,
    }


def strategy():
    return {
        "schema_version": "1.0.0",
        "identity": {"id": "oos-test", "name": "OOS test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
        "indicators": [],
        "entry_rules": {
            "long": {"type": "literal", "value": True},
            "short": {"type": "literal", "value": False},
        },
        "risk": {
            "sizing_method": "fixed_lot", "fixed_lot": 0.10,
            "stop_loss": {"method": "fixed_distance", "distance": 1.0, "unit": "price"},
        },
        "partial_exits": [
            {"stage": 1, "target": {"unit": "r_multiple", "value": 1}, "close_percent": 25},
            {"stage": 2, "target": {"unit": "r_multiple", "value": 2}, "close_percent": 25},
            {"stage": 3, "target": {"unit": "r_multiple", "value": 3}, "close_percent": 25},
            {"stage": 4, "target": {"unit": "r_multiple", "value": 4}, "close_percent": 25},
        ],
        "session_filters": [],
        "execution_preferences": {
            "allow_long": True, "allow_short": True, "confirmation_required": True,
            "entry_mode": "signal_only",
        },
    }


def costs():
    return BacktestCostModel(
        spread_price=0.20, slippage_price_per_side=0.05,
        commission_per_lot_per_side=3.0,
        price_value_per_unit_per_lot=100.0,
        minimum_lot=0.01, lot_step=0.01, maximum_lot=10.0,
    )


class OutOfSampleValidationTests(unittest.TestCase):
    def test_oos_uses_pre_split_bars_only_as_indicator_and_signal_context(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 100.2, 99.8, 100),
            bar(15, 101.5, 101.7, 101.3, 101.6),
            bar(20, 101.6, 101.8, 101.4, 101.7),
        ]
        split = bars[2]["timestamp"]
        result = run_out_of_sample_validation(
            strategy(), bars, split_timestamp=split,
            initial_balance=10_000, cost_model=costs(),
        )
        self.assertEqual(result["split_timestamp"], split)
        self.assertEqual(result["in_sample"]["bar_count"], 2)
        self.assertEqual(result["out_of_sample"]["bar_count"], 3)
        self.assertTrue(all(t["entry_signal_time"] >= split for t in result["out_of_sample"]["trades"]))
        self.assertTrue(all(t["entry_time"] >= split for t in result["out_of_sample"]["trades"]))
        self.assertEqual(result["out_of_sample"]["trades"][0]["entry_time"], bars[3]["timestamp"])

    def test_split_must_be_an_exact_bar_boundary_with_both_sides(self):
        bars = [bar(0, 100, 100.2, 99.8, 100), bar(5, 100, 100.2, 99.8, 100), bar(10, 100, 100.2, 99.8, 100)]
        with self.assertRaises(BacktestEngineError):
            run_out_of_sample_validation(
                strategy(), bars, split_timestamp="2026-12-27T10:06:00Z",
                initial_balance=10_000, cost_model=costs(),
            )

    def test_no_out_of_sample_trade_can_use_a_pre_split_signal(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 100.2, 99.8, 100),
            bar(15, 100, 100.2, 99.8, 100),
        ]
        result = run_out_of_sample_validation(
            strategy(), bars, split_timestamp=bars[2]["timestamp"],
            initial_balance=10_000, cost_model=costs(),
        )
        trades = result["out_of_sample"]["trades"]
        self.assertEqual(len(trades), 1)
        # The split bar itself is eligible to create a signal; no earlier
        # signal may be carried into the OOS segment.
        self.assertEqual(trades[0]["entry_signal_time"], bars[2]["timestamp"])
        self.assertEqual(trades[0]["entry_time"], bars[3]["timestamp"])

if __name__ == "__main__":
    unittest.main()
