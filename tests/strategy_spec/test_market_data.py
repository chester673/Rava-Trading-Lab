import math
import sys
import unittest
import json
from jsonschema import Draft202012Validator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from market_data import MarketDataError, validate_completed_bars


def bar(timestamp, close=100.0, **changes):
    item = {
        "symbol": "XAUUSD",
        "timeframe": "M5",
        "timestamp": timestamp,
        "open": close - 0.5,
        "high": close + 1.0,
        "low": close - 1.0,
        "close": close,
        "volume": 100,
        "is_closed": True,
    }
    item.update(changes)
    return item


class MarketDataTests(unittest.TestCase):
    def setUp(self):
        self.bars = [
            bar("2026-12-27T10:00:00Z", 100),
            bar("2026-12-27T10:05:00Z", 101),
        ]

    def test_market_data_schema_requires_completed_bars_and_supports_timeframe_notations(self):
        schema_path = ROOT / "contracts" / "market-data.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for timeframe in ("M5", "5M", "H1", "1H", "MN1"):
            candidate = {**self.bars[0], "timeframe": timeframe}
            self.assertEqual(list(validator.iter_errors(candidate)), [], timeframe)
        unclosed = {**self.bars[0], "is_closed": False}
        self.assertTrue(list(validator.iter_errors(unclosed)))

    def test_accepts_matching_chronological_completed_bars(self):
        result = validate_completed_bars(self.bars, "XAUUSD", "M5")
        self.assertEqual(len(result), 2)
        self.assertEqual(result[-1]["close"], 101)

    def test_rejects_unclosed_bar(self):
        bars = [*self.bars]
        bars[-1] = {**bars[-1], "is_closed": False}
        with self.assertRaisesRegex(MarketDataError, "completed"):
            validate_completed_bars(bars, "XAUUSD", "M5")

    def test_rejects_duplicate_or_out_of_order_timestamps(self):
        duplicate = [self.bars[0], {**self.bars[1], "timestamp": self.bars[0]["timestamp"]}]
        with self.assertRaisesRegex(MarketDataError, "strictly increasing"):
            validate_completed_bars(duplicate, "XAUUSD", "M5")
        reversed_bars = list(reversed(self.bars))
        with self.assertRaisesRegex(MarketDataError, "strictly increasing"):
            validate_completed_bars(reversed_bars, "XAUUSD", "M5")

    def test_rejects_market_identity_mismatch(self):
        with self.assertRaisesRegex(MarketDataError, "symbol"):
            validate_completed_bars(self.bars, "EURUSD", "M5")
        with self.assertRaisesRegex(MarketDataError, "timeframe"):
            validate_completed_bars(self.bars, "XAUUSD", "H1")

    def test_rejects_invalid_ohlc_and_non_finite_values(self):
        malformed = [self.bars[0], {**self.bars[1], "low": 102}]
        with self.assertRaisesRegex(MarketDataError, "OHLC"):
            validate_completed_bars(malformed, "XAUUSD", "M5")
        non_finite = [self.bars[0], {**self.bars[1], "close": math.nan}]
        with self.assertRaisesRegex(MarketDataError, "finite"):
            validate_completed_bars(non_finite, "XAUUSD", "M5")

    def test_rejects_naive_timestamps_and_empty_batches(self):
        naive = [self.bars[0], {**self.bars[1], "timestamp": "2026-12-27T10:05:00"}]
        with self.assertRaisesRegex(MarketDataError, "timezone"):
            validate_completed_bars(naive, "XAUUSD", "M5")
        with self.assertRaisesRegex(MarketDataError, "at least two"):
            validate_completed_bars([], "XAUUSD", "M5")


if __name__ == "__main__":
    unittest.main()
