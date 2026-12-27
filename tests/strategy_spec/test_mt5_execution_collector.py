import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

try:
    from mt5_execution_collector import normalize_mt5_demo_fill
except ImportError:
    normalize_mt5_demo_fill = None


class MT5DemoCollectorTests(unittest.TestCase):
    def test_buy_fill_uses_submission_ask_and_keeps_spread_separate(self):
        self.assertIsNotNone(
            normalize_mt5_demo_fill,
            "MT5 demo fill adapter is not implemented yet",
        )
        event = {
            "broker": "Broker-A",
            "account_type": "ECN",
            "account_mode": "demo",
            "symbol": "XAUUSD",
            "session": "London",
            "side": "buy",
            "execution_type": "market",
            "timestamp": "2026-12-27T10:00:00+00:00",
            "bid": 2650.00,
            "ask": 2650.20,
            "fill_price": 2650.25,
            "volume_lots": 0.01,
            "pip_size": 0.01,
            "deal_id": 987654,
            "order_id": 123456,
        }

        result = normalize_mt5_demo_fill(event)

        self.assertEqual(result["reference_price"], 2650.20)
        self.assertAlmostEqual(result["spread_price"], 0.20)
        self.assertAlmostEqual(result["signed_slippage_price"], 0.05)
        self.assertEqual(result["source_deal_id"], "987654")
        self.assertEqual(result["account_mode"], "demo")


if __name__ == "__main__":
    unittest.main()
