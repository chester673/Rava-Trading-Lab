"""Integration coverage for MT5 partial fills through CSV and research analysis."""
import csv
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from execution_research import analyze_execution_observations
from mt5_execution_collector import (
    MT5_FILL_CSV_FIELDS,
    normalize_mt5_demo_csv_row,
)


def partial_fill_rows():
    """Three deal rows for one order; each row carries its own actual fill."""
    common = {
        "broker": "Broker-A",
        "account_type": "ECN",
        "account_mode": "demo",
        "symbol": "XAUUSD",
        "session": "London",
        "side": "buy",
        "execution_type": "market",
        "bid": "2650.00",
        "ask": "2650.20",
        "reference_price": "2650.20",
        "spread_price": "0.20",
        "pip_size": "0.01",
        "volatility_regime": "normal",
        "order_id": "ORDER-42",
        "order_role": "entry",
        "request_time_utc": "2026-12-27T10:00:00Z",
        "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "",
        "deal_time_utc_status": "unknown",
    }
    fills = [
        ("DEAL-1", "0.004", "2650.22", "2026-12-27T10:00:01Z", "1798365601000"),
        ("DEAL-2", "0.003", "2650.24", "2026-12-27T10:00:02Z", "1798365602000"),
        ("DEAL-3", "0.003", "2650.19", "2026-12-27T10:00:04Z", "1798365604000"),
    ]
    rows = []
    for deal_id, volume, price, timestamp, time_msc in fills:
        rows.append({
            **common,
            "deal_id": deal_id,
            "volume_lots": volume,
            "fill_price": price,
            "timestamp": timestamp,
            "deal_time_msc": time_msc,
        })
    return rows


def parse_as_dict_reader(rows):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=MT5_FILL_CSV_FIELDS)
    writer.writeheader()
    writer.writerows(rows)
    buffer.seek(0)
    return list(csv.DictReader(buffer))


class MT5PartialFillIntegrationTests(unittest.TestCase):
    def test_partial_deals_remain_independent_with_one_shared_order_id(self):
        csv_rows = parse_as_dict_reader(partial_fill_rows())
        observations = [normalize_mt5_demo_csv_row(row) for row in csv_rows]

        self.assertEqual(len(observations), 3)
        self.assertEqual(
            [item["source_order_id"] for item in observations],
            ["ORDER-42", "ORDER-42", "ORDER-42"],
        )
        self.assertEqual(
            [item["source_deal_id"] for item in observations],
            ["DEAL-1", "DEAL-2", "DEAL-3"],
        )
        self.assertEqual(
            [item["volume_lots"] for item in observations],
            [0.004, 0.003, 0.003],
        )
        self.assertEqual(
            [item["timestamp"] for item in observations],
            [
                "2026-12-27T10:00:01Z",
                "2026-12-27T10:00:02Z",
                "2026-12-27T10:00:04Z",
            ],
        )
        self.assertAlmostEqual(sum(item["volume_lots"] for item in observations), 0.01)

    def test_research_analysis_counts_each_partial_deal_once(self):
        csv_rows = parse_as_dict_reader(partial_fill_rows())
        observations = [normalize_mt5_demo_csv_row(row) for row in csv_rows]
        report = analyze_execution_observations(observations)

        self.assertEqual(report["observation_count"], 3)
        self.assertEqual(report["group_count"], 1)
        group = report["groups"][0]
        self.assertEqual(group["sample_count"], 3)
        self.assertAlmostEqual(group["mean_volume_lots"], 0.01 / 3)
        self.assertEqual(group["adverse_fill_count"], 2)
        self.assertEqual(group["favorable_fill_count"], 1)
        self.assertEqual(group["first_observation_time"], "2026-12-27T10:00:01Z")
        self.assertEqual(group["last_observation_time"], "2026-12-27T10:00:04Z")


if __name__ == "__main__":
    unittest.main()
