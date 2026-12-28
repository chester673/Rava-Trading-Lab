import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from backtest_costs import BacktestCostModel, estimate_round_trip_cost_per_lot
from execution_research import (
    ExecutionResearchError,
    analyze_execution_observations,
    normalize_execution_observation,
    select_slippage_assumption,
)


def observation(**overrides):
    record = {
        "broker": "Broker-A",
        "account_type": "ECN",
        "symbol": "XAUUSD",
        "session": "London",
        "side": "buy",
        "execution_type": "market",
        "timestamp": "2026-12-01T10:00:00Z",
        "reference_price": 2650.00,
        "fill_price": 2650.30,
        "spread_price": 0.20,
        "volume_lots": 0.10,
        "pip_size": 0.01,
        "volatility_regime": "normal",
    }
    record.update(overrides)
    return record


class ExecutionResearchTests(unittest.TestCase):
    def test_normalization_computes_signed_adverse_slippage_and_pips(self):
        item = normalize_execution_observation(observation())
        self.assertAlmostEqual(item["signed_slippage_price"], 0.30)
        self.assertAlmostEqual(item["adverse_slippage_price"], 0.30)
        self.assertAlmostEqual(item["price_improvement_price"], 0.0)
        self.assertAlmostEqual(item["signed_slippage_pips"], 30.0)
        self.assertAlmostEqual(item["adverse_slippage_pips"], 30.0)

    def test_sell_slippage_uses_opposite_price_direction(self):
        item = normalize_execution_observation(
            observation(side="sell", reference_price=2650.00, fill_price=2649.97)
        )
        self.assertAlmostEqual(item["signed_slippage_price"], 0.03)
        self.assertAlmostEqual(item["adverse_slippage_pips"], 3.0)

    def test_favorable_execution_is_preserved_not_clamped_away(self):
        item = normalize_execution_observation(
            observation(reference_price=2650.00, fill_price=2649.98)
        )
        self.assertAlmostEqual(item["signed_slippage_price"], -0.02)
        self.assertEqual(item["adverse_slippage_price"], 0.0)
        self.assertAlmostEqual(item["price_improvement_price"], 0.02)

    def test_analysis_groups_by_broker_account_symbol_session_and_side(self):
        records = [
            observation(fill_price=2650.01),
            observation(fill_price=2650.03),
            observation(fill_price=2650.05),
            observation(broker="Broker-B", fill_price=2650.10),
            observation(side="sell", fill_price=2649.99),
        ]
        report = analyze_execution_observations(records)
        self.assertEqual(report["observation_count"], 5)
        self.assertEqual(len(report["groups"]), 3)
        london_buy = next(
            group for group in report["groups"]
            if group["broker"] == "Broker-A" and group["side"] == "buy"
        )
        self.assertEqual(london_buy["sample_count"], 3)
        self.assertAlmostEqual(london_buy["mean_adverse_slippage_price"], 0.03)
        self.assertAlmostEqual(london_buy["median_adverse_slippage_price"], 0.03)
        self.assertAlmostEqual(london_buy["p95_adverse_slippage_price"], 0.048)
        self.assertAlmostEqual(london_buy["max_adverse_slippage_price"], 0.05)

    def test_report_can_select_explicit_statistic_without_assuming_three_pips(self):
        report = analyze_execution_observations([
            observation(fill_price=2650.01),
            observation(fill_price=2650.04),
        ])
        value = select_slippage_assumption(report, statistic="p95")
        self.assertAlmostEqual(value, 0.0385)
        with self.assertRaises(ExecutionResearchError):
            select_slippage_assumption(report, statistic="p99")

    def test_invalid_or_incomplete_execution_data_is_rejected(self):
        invalid_cases = [
            observation(side="hold"),
            observation(fill_price=float("nan")),
            observation(pip_size=0),
            observation(timestamp="2026-12-01T10:00:00"),
            observation(volume_lots=-0.1),
            observation(spread_price=-0.1),
        ]
        for record in invalid_cases:
            with self.subTest(record=record):
                with self.assertRaises(ExecutionResearchError):
                    normalize_execution_observation(record)

    def test_empty_analysis_is_rejected(self):
        with self.assertRaises(ExecutionResearchError):
            analyze_execution_observations([])


    def test_measured_buy_and_sell_cohorts_feed_directional_backtest_costs(self):
        report = analyze_execution_observations([
            observation(side="buy", reference_price=2650.00, fill_price=2650.02),
            observation(side="sell", reference_price=2650.00, fill_price=2649.90),
        ])
        buy_slippage = select_slippage_assumption(
            report, statistic="p95", filters={"side": "buy"}
        )
        sell_slippage = select_slippage_assumption(
            report, statistic="p95", filters={"side": "sell"}
        )
        model = BacktestCostModel(
            spread_price=0.20,
            slippage_price_per_side=0.0,
            commission_per_lot_per_side=3.0,
            price_value_per_unit_per_lot=100.0,
            minimum_lot=0.01,
            lot_step=0.01,
            maximum_lot=10.0,
            buy_slippage_price_per_side=buy_slippage,
            sell_slippage_price_per_side=sell_slippage,
        )
        self.assertAlmostEqual(buy_slippage, 0.02)
        self.assertAlmostEqual(sell_slippage, 0.10)
        self.assertAlmostEqual(estimate_round_trip_cost_per_lot(model), 38.0)

if __name__ == "__main__":
    unittest.main()
