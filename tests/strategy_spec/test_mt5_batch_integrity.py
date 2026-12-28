"""Batch-level integrity tests for MT5 demo execution CSV ingestion."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

import mt5_execution_collector as collector
from execution_research import ExecutionResearchError
from test_mt5_partial_fill_integration import partial_fill_rows


def request_row(**overrides):
    row = {
        "request_time_utc": "2026-12-27T10:00:00Z",
        "broker": "Broker-A",
        "account_type": "ECN",
        "account_mode": "demo",
        "symbol": "XAUUSD",
        "side": "buy",
        "role": "entry",
        "bid": "2650.00",
        "ask": "2650.20",
        "volume_lots": "0.01",
        "pip_size": "0.01",
        "order_id": "ORDER-42",
        "session": "London",
        "volatility_regime": "normal",
    }
    row.update(overrides)
    return row


class MT5BatchIntegrityTests(unittest.TestCase):
    def batch_normalizer(self):
        function = getattr(collector, "normalize_mt5_demo_csv_batch", None)
        self.assertTrue(
            callable(function),
            "normalize_mt5_demo_csv_batch must validate cross-row and request/fill integrity",
        )
        return function

    def test_batch_accepts_multiple_partial_deals_for_completed_order(self):
        result = self.batch_normalizer()(
            partial_fill_rows(),
            [request_row()],
            completed_order_ids={"ORDER-42"},
        )
        self.assertEqual(len(result), 3)
        self.assertEqual([item["source_deal_id"] for item in result],
                         ["DEAL-1", "DEAL-2", "DEAL-3"])
        self.assertAlmostEqual(sum(item["volume_lots"] for item in result), 0.01)

    def test_batch_rejects_duplicate_deal_id_even_when_order_id_is_shared(self):
        rows = partial_fill_rows()
        rows[1]["deal_id"] = rows[0]["deal_id"]
        with self.assertRaisesRegex(ExecutionResearchError, "duplicate deal_id"):
            self.batch_normalizer()(rows, [request_row()])

    def test_batch_rejects_total_fill_volume_above_requested_volume(self):
        rows = partial_fill_rows()
        rows[2]["volume_lots"] = "0.004"
        with self.assertRaisesRegex(ExecutionResearchError, "exceeds requested volume"):
            self.batch_normalizer()(rows, [request_row()])

    def test_batch_rejects_completed_order_with_unfilled_remainder(self):
        rows = partial_fill_rows()[:2]
        with self.assertRaisesRegex(ExecutionResearchError, "does not match requested volume"):
            self.batch_normalizer()(
                rows, [request_row()], completed_order_ids={"ORDER-42"}
            )

    def test_batch_allows_incomplete_order_with_partial_volume(self):
        rows = partial_fill_rows()[:2]
        result = self.batch_normalizer()(rows, [request_row()])
        self.assertEqual(len(result), 2)
        self.assertAlmostEqual(sum(item["volume_lots"] for item in result), 0.007)

    def test_batch_rejects_fill_without_matching_request(self):
        rows = partial_fill_rows()
        rows[0]["order_id"] = "UNKNOWN-ORDER"
        with self.assertRaisesRegex(ExecutionResearchError, "no matching request"):
            self.batch_normalizer()(rows, [request_row()])

    def test_batch_rejects_zero_or_negative_fill_volume(self):
        rows = partial_fill_rows()
        rows[0]["volume_lots"] = "0"
        with self.assertRaisesRegex(ExecutionResearchError, "volume_lots"):
            self.batch_normalizer()(rows, [request_row()])


if __name__ == "__main__":
    unittest.main()
