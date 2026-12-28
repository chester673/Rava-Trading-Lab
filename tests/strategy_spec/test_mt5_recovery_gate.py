"""Fail-closed orchestration tests for the MT5 startup recovery gate."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import append_event, run_mt5_recovery_gate


class MT5RecoveryGateTests(unittest.TestCase):
    def test_unconfirmed_history_never_arms_or_overwrites_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            requests, fills = root / "requests.csv", root / "fills.csv"
            requests.write_bytes(b"preserve-request")
            fills.write_bytes(b"preserve-fill")
            result = run_mt5_recovery_gate(
                journal, [], [], requests, fills, history_complete=False,
            )
            self.assertFalse(result["ready"])
            self.assertEqual(result["status"], "halted")
            self.assertEqual(requests.read_bytes(), b"preserve-request")
            self.assertEqual(fills.read_bytes(), b"preserve-fill")

    def test_missing_history_payload_never_arms(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = run_mt5_recovery_gate(
                root / "journal.bin", None, [], root / "r.csv", root / "f.csv",
                history_complete=True,
            )
            self.assertFalse(result["ready"])
            self.assertIn("unavailable", result["halt_reason"])

    def test_confirmed_empty_history_rebuilds_empty_exports_and_arms(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = run_mt5_recovery_gate(
                root / "journal.bin", [], [], root / "r.csv", root / "f.csv",
                history_complete=True,
            )
            self.assertTrue(result["ready"])
            self.assertEqual(result["status"], "ready")
            self.assertEqual(result["request_rows"], 0)
            self.assertEqual(result["fill_rows"], 0)
            self.assertTrue((root / "r.csv").is_file())
            self.assertTrue((root / "f.csv").is_file())

    def test_prepared_request_without_exact_order_match_blocks_arming(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            append_event(journal, {
                "event_id": "PREP-1", "event_type": "REQUEST_PREPARED",
                "event_time_utc": "2026-12-28T10:00:00Z", "local_request_id": "REQ-1",
                "client_tag": "RVREQ1", "request_time_utc": "2026-12-28T10:00:00Z",
                "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
                "symbol": "XAUUSD", "side": "buy", "role": "entry",
                "bid": "2650.0", "ask": "2650.2", "requested_volume_lots": "0.01",
                "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
                "order_id": "", "deal_id": "", "fill_price": "",
                "fill_volume_lots": "", "deal_time_msc": "",
            })
            result = run_mt5_recovery_gate(
                journal, [], [], root / "r.csv", root / "f.csv", history_complete=True,
            )
            self.assertFalse(result["ready"])
            self.assertEqual(result["status"], "unresolved")
            self.assertEqual(result["unresolved_local_request_ids"], ["REQ-1"])
            self.assertFalse((root / "r.csv").exists())

    def test_exact_order_and_deal_history_is_journaled_and_exports_rebuilt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            append_event(journal, {
                "event_id": "PREP-2", "event_type": "REQUEST_PREPARED",
                "event_time_utc": "2026-12-28T10:00:00Z", "local_request_id": "REQ-2",
                "client_tag": "RVREQ2", "request_time_utc": "2026-12-28T10:00:00Z",
                "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
                "symbol": "XAUUSD", "side": "buy", "role": "entry",
                "bid": "2650.0", "ask": "2650.2", "requested_volume_lots": "0.01",
                "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
                "order_id": "", "deal_id": "", "fill_price": "",
                "fill_volume_lots": "", "deal_time_msc": "",
            })
            orders = [{"ticket": "7001", "comment": "RVREQ2", "symbol": "XAUUSD",
                       "side": "buy", "volume_lots": 0.01}]
            deals = [{"order_ticket": "7001", "ticket": "8001", "price": 2650.25,
                      "volume_lots": 0.01, "time_msc": 1798452000000,
                      "symbol": "XAUUSD", "side": "buy"}]
            result = run_mt5_recovery_gate(
                journal, orders, deals, root / "r.csv", root / "f.csv",
                history_complete=True,
            )
            self.assertTrue(result["ready"], result["halt_reason"])
            self.assertEqual(result["request_rows"], 1)
            self.assertEqual(result["fill_rows"], 1)
            replayed = __import__("mt5_execution_journal").replay_journal(journal)
            event_types = [event["event_type"] for event in replayed]
            self.assertIn("ORDER_RECOVERED", event_types)
            self.assertIn("DEAL_RECORDED", event_types)
            self.assertIn("8001", (root / "f.csv").read_text(encoding="utf-8"))

    def test_repeated_gate_run_is_idempotent_for_recovered_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            append_event(journal, {
                "event_id": "PREP-3", "event_type": "REQUEST_PREPARED",
                "event_time_utc": "2026-12-28T10:00:00Z", "local_request_id": "REQ-3",
                "client_tag": "RVREQ3", "request_time_utc": "2026-12-28T10:00:00Z",
                "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
                "symbol": "XAUUSD", "side": "sell", "role": "entry",
                "bid": "2650.0", "ask": "2650.2", "requested_volume_lots": "0.01",
                "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
                "order_id": "", "deal_id": "", "fill_price": "",
                "fill_volume_lots": "", "deal_time_msc": "",
            })
            orders = [{"ticket": "7002", "comment": "RVREQ3", "symbol": "XAUUSD",
                       "side": "sell", "volume_lots": 0.01}]
            deals = [{"order_ticket": "7002", "ticket": "8002", "price": 2649.9,
                      "volume_lots": 0.01, "time_msc": 1798452000001,
                      "symbol": "XAUUSD", "side": "sell"}]
            args = (journal, orders, deals, root / "r.csv", root / "f.csv")
            first = run_mt5_recovery_gate(*args, history_complete=True)
            before = journal.read_bytes()
            second = run_mt5_recovery_gate(*args, history_complete=True)
            self.assertTrue(first["ready"], first["halt_reason"])
            self.assertTrue(second["ready"], second["halt_reason"])
            self.assertEqual(journal.read_bytes(), before)


    def test_multiple_exact_client_tag_matches_are_ambiguous(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            append_event(journal, {
                "event_id": "PREP-DUP", "event_type": "REQUEST_PREPARED",
                "event_time_utc": "2026-12-28T10:00:00Z", "local_request_id": "REQ-DUP",
                "client_tag": "RV-DUP", "request_time_utc": "2026-12-28T10:00:00Z",
                "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
                "symbol": "XAUUSD", "side": "buy", "role": "entry",
                "bid": "2650.0", "ask": "2650.2", "requested_volume_lots": "0.01",
                "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
                "order_id": "", "deal_id": "", "fill_price": "",
                "fill_volume_lots": "", "deal_time_msc": "",
            })
            orders = [
                {"ticket": "7101", "comment": "RV-DUP", "symbol": "XAUUSD",
                 "side": "buy", "volume_lots": 0.01},
                {"ticket": "7102", "comment": "RV-DUP", "symbol": "XAUUSD",
                 "side": "buy", "volume_lots": 0.01},
            ]
            result = run_mt5_recovery_gate(
                journal, orders, [], root / "r.csv", root / "f.csv",
                history_complete=True,
            )
            self.assertFalse(result["ready"])
            self.assertEqual(result["status"], "halted")
            self.assertIn("ambiguous exact client_tag", result["halt_reason"])
            self.assertFalse((root / "r.csv").exists())

    def test_exact_client_tag_with_conflicting_symbol_halts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "journal.bin"
            append_event(journal, {
                "event_id": "PREP-CONFLICT", "event_type": "REQUEST_PREPARED",
                "event_time_utc": "2026-12-28T10:00:00Z", "local_request_id": "REQ-CONFLICT",
                "client_tag": "RV-CONFLICT", "request_time_utc": "2026-12-28T10:00:00Z",
                "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
                "symbol": "XAUUSD", "side": "buy", "role": "entry",
                "bid": "2650.0", "ask": "2650.2", "requested_volume_lots": "0.01",
                "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
                "order_id": "", "deal_id": "", "fill_price": "",
                "fill_volume_lots": "", "deal_time_msc": "",
            })
            orders = [
                {"ticket": "7201", "comment": "RV-CONFLICT", "symbol": "EURUSD",
                 "side": "buy", "volume_lots": 0.01},
            ]
            result = run_mt5_recovery_gate(
                journal, orders, [], root / "r.csv", root / "f.csv",
                history_complete=True,
            )
            self.assertFalse(result["ready"])
            self.assertEqual(result["status"], "halted")
            self.assertIn("unexpected symbol", result["halt_reason"])
            self.assertFalse((root / "r.csv").exists())


if __name__ == "__main__":
    unittest.main()
