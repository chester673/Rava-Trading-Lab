import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from backtest_cli import build_report, load_bars_csv, load_cost_model, main
from backtest_costs import BacktestCostModel


def strategy():
    return {
        "schema_version": "1.0.0",
        "identity": {"id": "cli-test", "name": "CLI test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
        "indicators": [],
        "entry_rules": {
            "long": {"type": "literal", "value": True},
            "short": {"type": "literal", "value": False},
        },
        "risk": {
            "sizing_method": "fixed_lot",
            "fixed_lot": 0.10,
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
            "allow_long": True,
            "allow_short": True,
            "confirmation_required": True,
            "entry_mode": "signal_only",
        },
    }


def costs_payload():
    return {
        "spread_price": 0.20,
        "slippage_price_per_side": 0.05,
        "commission_per_lot_per_side": 3.0,
        "price_value_per_unit_per_lot": 100.0,
        "minimum_lot": 0.01,
        "lot_step": 0.01,
        "maximum_lot": 10.0,
    }


def write_csv(path):
    rows = [
        ["XAUUSD", "M5", "2026-12-27T10:00:00Z", 100, 100.2, 99.8, 100, 1000, "true"],
        ["XAUUSD", "M5", "2026-12-27T10:05:00Z", 100, 100.2, 99.8, 100, 1000, "true"],
        ["XAUUSD", "M5", "2026-12-27T10:10:00Z", 100.2, 100.4, 100.0, 100.2, 1000, "true"],
        ["XAUUSD", "M5", "2026-12-27T10:15:00Z", 100.2, 100.4, 100.0, 100.2, 1000, "true"],
    ]
    with path.open("w", encoding="utf-8", newline="") as destination:
        writer = csv.writer(destination)
        writer.writerow(["symbol", "timeframe", "timestamp", "open", "high", "low", "close", "volume", "is_closed"])
        writer.writerows(rows)


class BacktestCliTests(unittest.TestCase):
    def test_loads_completed_bars_and_explicit_costs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bars_path = root / "bars.csv"
            costs_path = root / "costs.json"
            write_csv(bars_path)
            costs_path.write_text(json.dumps(costs_payload()), encoding="utf-8")
            bars = load_bars_csv(bars_path)
            model = load_cost_model(costs_path)
            self.assertEqual(len(bars), 4)
            self.assertTrue(all(item["is_closed"] is True for item in bars))
            self.assertEqual(model.spread_price, 0.20)

    def test_build_report_runs_engine_and_contains_metrics_and_assumptions(self):
        with tempfile.TemporaryDirectory() as temp:
            bars_path = Path(temp) / "bars.csv"
            write_csv(bars_path)
            report = build_report(
                strategy(), load_bars_csv(bars_path),
                BacktestCostModel(**costs_payload()),
                initial_balance=10_000, point_size=None, split_timestamp=None,
            )
            self.assertEqual(report["report_version"], "1.0.0")
            self.assertEqual(report["market"]["symbol"], "XAUUSD")
            self.assertEqual(report["result"]["metrics"]["trade_count"], 1)
            self.assertIn("cost_model", report["assumptions"])

    def test_cli_writes_a_json_report_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            strategy_path = root / "strategy.json"
            bars_path = root / "bars.csv"
            costs_path = root / "costs.json"
            report_path = root / "report.json"
            strategy_path.write_text(json.dumps(strategy()), encoding="utf-8")
            costs_path.write_text(json.dumps(costs_payload()), encoding="utf-8")
            write_csv(bars_path)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main([
                    "--strategy", str(strategy_path),
                    "--bars", str(bars_path),
                    "--costs", str(costs_path),
                    "--initial-balance", "10000",
                    "--report", str(report_path),
                ])
            self.assertEqual(code, 0)
            self.assertTrue(report_path.exists())
            saved = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["result"]["metrics"]["trade_count"], 1)

    def test_csv_requires_explicit_completion_and_market_columns(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.csv"
            path.write_text("timestamp,open,high,low,close\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing required columns"):
                load_bars_csv(path)

    def test_cost_loader_rejects_unknown_or_incomplete_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "costs.json"
            path.write_text(json.dumps({**costs_payload(), "slipage": 1}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown cost configuration fields"):
                load_cost_model(path)
            path.write_text(json.dumps({"spread_price": 0.1}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing required fields"):
                load_cost_model(path)



    def test_official_xauusd_example_runs_through_backtest_engine(self):
        from datetime import datetime, timedelta, timezone
        from validate import load_strategy

        example_path = ROOT / "strategy-spec" / "examples" / "xauusd_m5_research.json"
        example = load_strategy(example_path)
        start = datetime(2026, 1, 5, tzinfo=timezone.utc)
        bars = []
        previous = 2000.0
        for index in range(80):
            close = 2000.0 + index * 0.15
            bars.append({
                "symbol": "XAUUSD",
                "timeframe": "M5",
                "timestamp": (start + timedelta(minutes=5 * index)).isoformat().replace("+00:00", "Z"),
                "open": previous,
                "high": max(previous, close) + 0.25,
                "low": min(previous, close) - 0.25,
                "close": close,
                "volume": 1000,
                "is_closed": True,
            })
            previous = close
        report = build_report(
            example, bars, BacktestCostModel(**costs_payload()),
            initial_balance=10_000, point_size=None, split_timestamp=None,
        )
        self.assertEqual(report["market"]["symbol"], "XAUUSD")
        self.assertEqual(report["dataset"]["bar_count"], 80)

if __name__ == "__main__":
    unittest.main()
