import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from execution_research import ExecutionResearchError
from mt5_execution_collector import normalize_mt5_demo_fill


def sample_event(**overrides):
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
    event.update(overrides)
    return event


class MT5DemoCollectorTests(unittest.TestCase):
    def test_buy_fill_uses_submission_ask_and_keeps_spread_separate(self):
        result = normalize_mt5_demo_fill(sample_event())
        self.assertEqual(result["reference_price"], 2650.20)
        self.assertAlmostEqual(result["spread_price"], 0.20)
        self.assertAlmostEqual(result["signed_slippage_price"], 0.05)
        self.assertEqual(result["source_deal_id"], "987654")
        self.assertEqual(result["account_mode"], "demo")

    def test_sell_fill_uses_submission_bid_not_ask(self):
        result = normalize_mt5_demo_fill(sample_event(side="sell", fill_price=2649.98))
        self.assertEqual(result["reference_price"], 2650.00)
        self.assertAlmostEqual(result["spread_price"], 0.20)
        self.assertAlmostEqual(result["signed_slippage_price"], 0.02)

    def test_real_account_is_rejected_before_normalization(self):
        with self.assertRaisesRegex(ExecutionResearchError, "demo accounts only"):
            normalize_mt5_demo_fill(sample_event(account_mode="real"))

    def test_symbol_suffix_is_rejected_instead_of_silently_mapping(self):
        with self.assertRaisesRegex(ExecutionResearchError, "exact XAUUSD"):
            normalize_mt5_demo_fill(sample_event(symbol="XAUUSD.a"))

    def test_invalid_quote_order_is_rejected(self):
        with self.assertRaisesRegex(ExecutionResearchError, "ask must be"):
            normalize_mt5_demo_fill(sample_event(bid=2650.30, ask=2650.20))

    def test_partial_fill_has_independent_deal_identity_and_actual_volume(self):
        result = normalize_mt5_demo_fill(sample_event(
            deal_id=987655, volume_lots=0.004, fill_price=2650.22
        ))
        self.assertEqual(result["source_deal_id"], "987655")
        self.assertEqual(result["volume_lots"], 0.004)

    def test_sensitive_and_unrecognized_input_fields_are_not_copied(self):
        result = normalize_mt5_demo_fill(sample_event(
            account_number="12345678", password="do-not-store",
            access_token="secret", server_login="private-login",
        ))
        self.assertNotIn("account_number", result)
        self.assertNotIn("password", result)
        self.assertNotIn("access_token", result)
        self.assertNotIn("server_login", result)
        self.assertNotIn("account_id", result)


if __name__ == "__main__":
    unittest.main()
