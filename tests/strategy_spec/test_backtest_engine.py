import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from backtest_costs import BacktestCostModel
from backtest_engine import BacktestEngineError, run_backtest


def bar(minute, open_, high, low, close):
    return {
        "symbol": "XAUUSD", "timeframe": "M5",
        "timestamp": f"2026-12-27T10:{minute:02d}:00Z",
        "open": open_, "high": high, "low": low, "close": close,
        "volume": 1000, "is_closed": True,
    }


def strategy(*, stop_distance=1.0, move_stop="unchanged"):
    return {
        "schema_version": "1.0.0",
        "identity": {"id": "bt-test", "name": "Backtest test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
        "indicators": [],
        "entry_rules": {
            "long": {"type": "literal", "value": True},
            "short": {"type": "literal", "value": False},
        },
        "risk": {
            "sizing_method": "fixed_lot", "fixed_lot": 0.10,
            "stop_loss": {
                "method": "fixed_distance", "distance": stop_distance, "unit": "price"
            },
        },
        "partial_exits": [
            {"stage": 1, "target": {"unit": "r_multiple", "value": 1}, "close_percent": 25, "move_stop_to": move_stop},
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


class BacktestEngineTests(unittest.TestCase):
    def test_entry_executes_at_next_bar_open_not_signal_bar_close(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 101.5, 101.7, 101.3, 101.6),
            bar(15, 101.6, 101.8, 101.4, 101.7),
        ]
        result = run_backtest(strategy(), bars, initial_balance=10_000, cost_model=costs())
        self.assertEqual(len(result.trades), 1)
        self.assertAlmostEqual(result.trades[0]["entry_mid_price"], 101.5)
        self.assertAlmostEqual(result.trades[0]["entry_price"], 101.65)
        self.assertEqual(result.trades[0]["entry_signal_time"], bars[1]["timestamp"])

    def test_stop_first_closes_entire_position_when_stop_and_target_hit_same_bar(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 102.5, 98.5, 101),
        ]
        result = run_backtest(strategy(), bars, initial_balance=10_000, cost_model=costs())
        trade = result.trades[0]
        self.assertEqual(trade["exit_reason"], "stop_loss")
        self.assertEqual(trade["partial_exit_count"], 0)
        self.assertAlmostEqual(trade["remaining_lots"], 0.0)

    def test_partial_targets_close_percent_of_initial_volume_and_force_close_at_end(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 101.5, 99.8, 101.2),
        ]
        result = run_backtest(strategy(), bars, initial_balance=10_000, cost_model=costs())
        trade = result.trades[0]
        self.assertEqual(trade["partial_exit_count"], 1)
        self.assertAlmostEqual(trade["partial_exits"][0]["lots"], 0.02)
        self.assertEqual(trade["exit_reason"], "end_of_data")
        self.assertAlmostEqual(trade["remaining_lots"], 0.0)


    def test_all_four_targets_in_one_bar_close_position_without_state_error(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 105.0, 99.8, 104.5),
        ]
        result = run_backtest(strategy(), bars, initial_balance=10_000, cost_model=costs())
        self.assertEqual(len(result.trades), 1)
        self.assertEqual(result.trades[0]["partial_exit_count"], 4)
        self.assertEqual(result.trades[0]["exit_reason"], "partial_take_profit")
        self.assertAlmostEqual(result.trades[0]["remaining_lots"], 0.0)

    def test_session_filters_and_undefined_trailing_stop_fail_closed(self):
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
        ]
        with self.assertRaises(BacktestEngineError):
            run_backtest(
                {**strategy(), "session_filters": [{"name": "London", "timezone": "Europe/London", "start": "08:00", "end": "17:00"}]},
                bars, initial_balance=10_000, cost_model=costs(),
            )
        with self.assertRaises(BacktestEngineError):
            run_backtest(strategy(move_stop="trailing"), bars, initial_balance=10_000, cost_model=costs())


    def test_short_entry_and_exit_use_their_actual_buy_sell_slippage_sides(self):
        asymmetric_costs = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.05,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
        )
        object.__setattr__(asymmetric_costs, "buy_slippage_price_per_side", 0.02)
        object.__setattr__(asymmetric_costs, "sell_slippage_price_per_side", 0.10)
        short_strategy = strategy()
        short_strategy["entry_rules"] = {
            "long": {"type": "literal", "value": False},
            "short": {"type": "literal", "value": True},
        }
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 100.2, 99.8, 100),
        ]
        result = run_backtest(
            short_strategy, bars, initial_balance=10_000,
            cost_model=asymmetric_costs,
        )
        trade = result.trades[0]
        self.assertAlmostEqual(trade["entry_price"], 99.80)
        self.assertAlmostEqual(trade["exit_price"], 100.12)

    def test_risk_sizing_preserves_directional_slippage_inputs(self):
        asymmetric_costs = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.05,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
        )
        object.__setattr__(asymmetric_costs, "buy_slippage_price_per_side", 0.01)
        object.__setattr__(asymmetric_costs, "sell_slippage_price_per_side", 0.30)
        risk_strategy = strategy(stop_distance=2.0)
        risk_strategy["risk"]["sizing_method"] = "risk_percent"
        risk_strategy["risk"]["risk_percent"] = 1.0
        risk_strategy["risk"].pop("fixed_lot")
        bars = [
            bar(0, 100, 100.2, 99.8, 100),
            bar(5, 100, 100.2, 99.8, 100),
            bar(10, 100, 100.2, 99.8, 100),
        ]
        result = run_backtest(
            risk_strategy, bars, initial_balance=10_000,
            cost_model=asymmetric_costs,
        )
        self.assertAlmostEqual(result.trades[0]["initial_lots"], 0.38)

if __name__ == "__main__":
    unittest.main()
