import math
import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from backtest_costs import (
    BacktestCostError,
    BacktestCostModel,
    calculate_position_size,
    estimate_round_trip_cost_per_lot,
)


class BacktestCostModelTests(unittest.TestCase):
    def setUp(self):
        self.model = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.05,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
        )

    def test_round_trip_cost_includes_spread_slippage_and_both_commissions(self):
        self.assertAlmostEqual(
            estimate_round_trip_cost_per_lot(self.model),
            (0.20 + 2.0 * 0.05) * 100.0 + 6.0,
        )

    def test_risk_sizing_accounts_for_stop_distance_and_round_trip_costs(self):
        lots = calculate_position_size(
            balance=10_000.0,
            risk_percent=1.0,
            stop_distance=2.0,
            model=self.model,
        )
        expected_raw = 100.0 / (2.0 * 100.0 + 36.0)
        expected = math.floor(expected_raw / 0.01) * 0.01
        self.assertAlmostEqual(lots, expected)

    def test_fixed_lot_is_capped_and_floored_to_step(self):
        self.assertAlmostEqual(
            calculate_position_size(
                balance=10_000.0, risk_percent=None, stop_distance=2.0,
                model=self.model, fixed_lot=0.127,
            ),
            0.12,
        )
        self.assertAlmostEqual(
            calculate_position_size(
                balance=10_000.0, risk_percent=None, stop_distance=2.0,
                model=self.model, fixed_lot=50.0,
            ),
            10.0,
        )

    def test_position_below_minimum_is_rejected_not_rounded_up(self):
        with self.assertRaises(BacktestCostError):
            calculate_position_size(
                balance=100.0, risk_percent=1.0, stop_distance=100.0,
                model=self.model,
            )

    def test_invalid_non_finite_or_non_positive_inputs_are_rejected(self):
        with self.assertRaises(BacktestCostError):
            BacktestCostModel(
                spread_price=float("nan"),
                slippage_price_per_side=0.0,
                commission_per_lot_per_side=0.0,
                price_value_per_unit_per_lot=100.0,
                minimum_lot=0.01, lot_step=0.01, maximum_lot=1.0,
            )
        with self.assertRaises(BacktestCostError):
            calculate_position_size(
                balance=10_000.0, risk_percent=1.0, stop_distance=0.0,
                model=self.model,
            )

    def test_round_trip_cost_is_never_negative(self):
        free = BacktestCostModel(
            spread_price=0.0, slippage_price_per_side=0.0,
            commission_per_lot_per_side=0.0,
            price_value_per_unit_per_lot=1.0,
            minimum_lot=0.01, lot_step=0.01, maximum_lot=1.0,
        )
        self.assertEqual(estimate_round_trip_cost_per_lot(free), 0.0)


    def test_round_trip_cost_uses_independent_buy_and_sell_slippage(self):
        asymmetric = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.05,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
        )
        object.__setattr__(asymmetric, "buy_slippage_price_per_side", 0.02)
        object.__setattr__(asymmetric, "sell_slippage_price_per_side", 0.10)
        self.assertAlmostEqual(
            estimate_round_trip_cost_per_lot(asymmetric),
            (0.20 + 0.02 + 0.10) * 100.0 + 6.0,
        )


    def test_slippage_lookup_fails_closed_for_incomplete_directional_pair(self):
        asymmetric = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.05,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
        )
        object.__setattr__(asymmetric, "buy_slippage_price_per_side", 0.02)
        with self.assertRaises(BacktestCostError):
            asymmetric.slippage_for_side("buy")

if __name__ == "__main__":
    unittest.main()
