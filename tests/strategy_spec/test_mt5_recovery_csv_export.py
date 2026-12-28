"""Deterministic CSV projection tests for MT5 journal recovery."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import MT5JournalError, write_recovered_csvs


class RecoveredCsvExportTests(unittest.TestCase):
    def request_row(self):
        return {
            "request_time_utc": "2026-12-28T10:00:00Z", "broker": "Broker-A",
            "account_type": "ECN", "account_mode": "demo", "symbol": "XAUUSD",
            "side": "buy", "role": "entry", "bid": "2650.0", "ask": "2650.2",
            "volume_lots": "0.01", "pip_size": "0.01", "order_id": "ORDER-1",
            "session": "London", "volatility_regime": "normal",
        }

    def fill_row(self):
        return {
            "timestamp": "2026-12-28T10:00:01.000Z", "broker": "Broker-A",
            "account_type": "ECN", "account_mode": "demo", "symbol": "XAUUSD",
            "session": "London", "side": "buy", "execution_type": "market",
            "bid": "2650.0", "ask": "2650.2", "reference_price": "2650.2",
            "fill_price": "2650.25", "spread_price": "0.2", "volume_lots": "0.01",
            "pip_size": "0.01", "volatility_regime": "normal", "deal_id": "DEAL-1",
            "order_id": "ORDER-1", "order_role": "entry",
            "request_time_utc": "2026-12-28T10:00:00Z", "deal_time_msc": "1798452001000",
        }

    def test_writes_stable_headers_and_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            requests, fills = root / "requests.csv", root / "fills.csv"
            counts = write_recovered_csvs(
                {"request_rows": [self.request_row()], "fill_rows": [self.fill_row()],
                 "unresolved_local_request_ids": []}, requests, fills,
            )
            self.assertEqual(counts, {"request_rows": 1, "fill_rows": 1})
            with requests.open(encoding="utf-8", newline="") as handle:
                request_data = list(csv.DictReader(handle))
            with fills.open(encoding="utf-8", newline="") as handle:
                fill_data = list(csv.DictReader(handle))
            self.assertEqual(request_data[0]["order_id"], "ORDER-1")
            self.assertEqual(fill_data[0]["deal_id"], "DEAL-1")
            self.assertEqual(requests.read_bytes().splitlines()[0],
                b"request_time_utc,broker,account_type,account_mode,symbol,side,role,bid,ask,volume_lots,pip_size,order_id,session,volatility_regime")
            self.assertEqual(fills.read_bytes().splitlines()[0],
                b"timestamp,broker,account_type,account_mode,symbol,session,side,execution_type,bid,ask,reference_price,fill_price,spread_price,volume_lots,pip_size,volatility_regime,deal_id,order_id,order_role,request_time_utc,deal_time_msc")

    def test_repeated_export_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            recovery = {"request_rows": [self.request_row()], "fill_rows": [self.fill_row()],
                        "unresolved_local_request_ids": []}
            write_recovered_csvs(recovery, root / "r.csv", root / "f.csv")
            first = ((root / "r.csv").read_bytes(), (root / "f.csv").read_bytes())
            write_recovered_csvs(recovery, root / "r.csv", root / "f.csv")
            second = ((root / "r.csv").read_bytes(), (root / "f.csv").read_bytes())
            self.assertEqual(first, second)

    def test_refuses_unresolved_recovery_without_touching_existing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            requests, fills = root / "r.csv", root / "f.csv"
            requests.write_bytes(b"old requests")
            fills.write_bytes(b"old fills")
            with self.assertRaisesRegex(MT5JournalError, "unresolved"):
                write_recovered_csvs(
                    {"request_rows": [], "fill_rows": [],
                     "unresolved_local_request_ids": ["REQ-1"]}, requests, fills,
                )
            self.assertEqual(requests.read_bytes(), b"old requests")
            self.assertEqual(fills.read_bytes(), b"old fills")

    def test_refuses_incomplete_rows_and_same_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(MT5JournalError, "missing fields"):
                write_recovered_csvs(
                    {"request_rows": [{"order_id": "ORDER-1"}], "fill_rows": [],
                     "unresolved_local_request_ids": []}, root / "r.csv", root / "f.csv",
                )
            with self.assertRaisesRegex(MT5JournalError, "different"):
                write_recovered_csvs(
                    {"request_rows": [], "fill_rows": [], "unresolved_local_request_ids": []},
                    root / "same.csv", root / "same.csv",
                )


if __name__ == "__main__":
    unittest.main()
