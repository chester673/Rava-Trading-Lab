"""Crash/restart replay tests for the MT5 demo execution journal."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import (
    MT5_JOURNAL_FIELDS,
    MT5JournalError,
    recover_mt5_demo_journal,
)


def prepared(event_id="EV-1", local_id="REQ-1", **overrides):
    row = {
        "event_id": event_id, "event_type": "REQUEST_PREPARED",
        "event_time_utc": "2026-12-27T10:00:00Z", "local_request_id": local_id,
        "order_id": "", "deal_id": "", "client_tag": "RAVA-REQ-0001", "request_time_utc": "2026-12-27T10:00:00Z",
        "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
        "symbol": "XAUUSD", "side": "buy", "role": "entry",
        "bid": "2650.00", "ask": "2650.20", "requested_volume_lots": "0.01",
        "pip_size": "0.01", "session": "London", "volatility_regime": "normal",
        "fill_price": "", "fill_volume_lots": "", "deal_time_msc": "",
        "server_utc_offset_seconds": "0", "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "", "deal_time_utc_status": "",
    }
    row.update(overrides)
    return row


def ack(event_id="EV-2", local_id="REQ-1", order_id="ORDER-1", kind="ORDER_ACCEPTED"):
    return {
        "event_id": event_id, "event_type": kind,
        "event_time_utc": "2026-12-27T10:00:00Z", "local_request_id": local_id,
        "order_id": order_id, "deal_id": "", "client_tag": "RAVA-REQ-0001", "request_time_utc": "",
        "broker": "", "account_type": "", "account_mode": "", "symbol": "",
        "side": "", "role": "", "bid": "", "ask": "", "requested_volume_lots": "",
        "pip_size": "", "session": "", "volatility_regime": "",
        "fill_price": "", "fill_volume_lots": "", "deal_time_msc": "",
        "server_utc_offset_seconds": "", "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "", "deal_time_utc_status": "",
    }


def fill(event_id="EV-3", deal_id="DEAL-1", local_id="REQ-1", order_id="ORDER-1"):
    return {
        "event_id": event_id, "event_type": "FILL_CAPTURED",
        "event_time_utc": "2026-12-27T10:00:01Z", "local_request_id": local_id,
        "order_id": order_id, "deal_id": deal_id, "client_tag": "", "request_time_utc": "",
        "broker": "", "account_type": "", "account_mode": "", "symbol": "",
        "side": "", "role": "", "bid": "", "ask": "", "requested_volume_lots": "",
        "pip_size": "", "session": "", "volatility_regime": "",
        "fill_price": "2650.25", "fill_volume_lots": "0.01",
        "deal_time_msc": "1798365601000",
        "server_utc_offset_seconds": "",
        "deal_time_utc": "2026-12-27T10:00:01Z",
        "deal_server_utc_offset_seconds": "0",
        "deal_time_utc_status": "observed",
    }


class JournalRecoveryTests(unittest.TestCase):
    def recover(self, rows):
        return recover_mt5_demo_journal(rows)

    def test_recovers_prepared_request_ack_and_fill_after_restart(self):
        result = self.recover([prepared(), ack(), fill()])
        self.assertEqual(len(result["request_rows"]), 1)
        self.assertEqual(result["request_rows"][0]["order_id"], "ORDER-1")
        self.assertEqual(len(result["fill_rows"]), 1)
        self.assertEqual(result["fill_rows"][0]["deal_id"], "DEAL-1")
        self.assertEqual(result["unresolved_local_request_ids"], [])
        self.assertEqual(result["completed_order_ids"], set())

    def test_keeps_prepared_but_unacknowledged_request_unresolved(self):
        result = self.recover([prepared()])
        self.assertEqual(result["unresolved_local_request_ids"], ["REQ-1"])
        self.assertEqual(result["fill_rows"], [])

    def test_accepts_exact_duplicate_event_id_idempotently(self):
        row = prepared()
        result = self.recover([row, dict(row)])
        self.assertEqual(len(result["request_rows"]), 0)
        self.assertEqual(result["unresolved_local_request_ids"], ["REQ-1"])

    def test_rejects_conflicting_reuse_of_event_id(self):
        first = prepared()
        second = dict(first, bid="2649.99")
        with self.assertRaisesRegex(MT5JournalError, "event_id"):
            self.recover([first, second])

    def test_rejects_order_recovery_with_nonmatching_client_tag(self):
        bad_ack = dict(ack(kind="ORDER_RECOVERED"), client_tag="RAVA-REQ-OTHER")
        with self.assertRaisesRegex(MT5JournalError, "client_tag"):
            self.recover([prepared(), bad_ack])

    def test_rejects_duplicate_deal_id_across_events(self):
        rows = [prepared(), ack(), fill(), dict(fill(event_id="EV-4"))]
        with self.assertRaisesRegex(MT5JournalError, "deal_id"):
            self.recover(rows)

    def test_rejects_fill_for_unacknowledged_or_wrong_order(self):
        with self.assertRaisesRegex(MT5JournalError, "does not match"):
            self.recover([prepared(), ack(), fill(order_id="OTHER")])

    def test_rejects_real_account_and_wrong_symbol(self):
        with self.assertRaisesRegex(MT5JournalError, "demo"):
            self.recover([prepared(account_mode="real")])
        with self.assertRaisesRegex(MT5JournalError, "XAUUSD"):
            self.recover([prepared(symbol="XAUUSD.a")])

    def test_order_finalized_marks_completed_order(self):
        final = ack(event_id="EV-4", kind="ORDER_FINALIZED")
        result = self.recover([prepared(), ack(), fill(), final])
        self.assertEqual(result["completed_order_ids"], {"ORDER-1"})

    def test_rejects_unknown_event_type_and_missing_fields(self):
        with self.assertRaisesRegex(MT5JournalError, "event_type"):
            self.recover([prepared(event_type="UNKNOWN")])
        row = prepared()
        del row["ask"]
        with self.assertRaisesRegex(MT5JournalError, "missing"):
            self.recover([row])

    def test_accepts_approved_order_bound_and_deal_recorded_event_names(self):
        order_bound = ack(kind="ORDER_BOUND")
        deal_recorded = fill()
        deal_recorded["event_type"] = "DEAL_RECORDED"
        result = self.recover([prepared(), order_bound, deal_recorded])
        self.assertEqual(len(result["request_rows"]), 1)
        self.assertEqual(result["request_rows"][0]["order_id"], "ORDER-1")
        self.assertEqual(len(result["fill_rows"]), 1)
        self.assertEqual(result["fill_rows"][0]["deal_id"], "DEAL-1")

    def test_rejects_prepared_request_without_correlation_tag(self):
        with self.assertRaisesRegex(MT5JournalError, "client_tag"):
            self.recover([prepared(client_tag="")])

    def test_rejects_order_ticket_reused_by_distinct_requests(self):
        first = prepared(client_tag="RAVA-REQ-0001")
        second = prepared(event_id="EV-10", local_id="REQ-2", client_tag="RAVA-REQ-0002")
        first_bound = ack(event_id="EV-2", local_id="REQ-1", order_id="ORDER-SHARED", kind="ORDER_BOUND")
        second_bound = ack(event_id="EV-11", local_id="REQ-2", order_id="ORDER-SHARED", kind="ORDER_BOUND")
        second_bound["client_tag"] = "RAVA-REQ-0002"
        with self.assertRaisesRegex(MT5JournalError, "multiple requests"):
            self.recover([first, second, first_bound, second_bound])


if __name__ == "__main__":
    unittest.main()


class JournalFileTests(unittest.TestCase):
    def test_append_and_replay_uses_versioned_integrity_framing(self):
        import tempfile
        from pathlib import Path
        from mt5_execution_journal import append_event, replay_journal
        event = prepared()
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "execution.journal"
            append_event(journal, event)
            records = replay_journal(journal)
            self.assertEqual(records, [event])
            raw = journal.read_bytes()
            self.assertIn(b'"schema_version":2', raw)
            self.assertTrue(raw.endswith(b"\n"))

    def test_replay_ignores_only_incomplete_trailing_append(self):
        import tempfile
        from pathlib import Path
        from mt5_execution_journal import append_event, replay_journal
        event = prepared()
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "execution.journal"
            append_event(journal, event)
            with journal.open("ab") as handle:
                handle.write(b"00000040:deadbeef")
            self.assertEqual(replay_journal(journal), [event])

    def test_replay_rejects_corruption_in_middle_of_journal(self):
        import tempfile
        from pathlib import Path
        from mt5_execution_journal import append_event, replay_journal
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "execution.journal"
            append_event(journal, prepared())
            append_event(journal, ack())
            raw = bytearray(journal.read_bytes())
            first_record_end = raw.index(b"\n") + 1
            second_payload_start = first_record_end + 8 + 1 + 64 + 1
            raw[second_payload_start + 10] ^= 1
            journal.write_bytes(raw)
            with self.assertRaisesRegex(MT5JournalError, "checksum|corrupt"):
                replay_journal(journal)

    def test_append_is_idempotent_for_exact_event_and_rejects_conflicting_id(self):
        import tempfile
        from pathlib import Path
        from mt5_execution_journal import append_event, replay_journal
        event = prepared()
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "execution.journal"
            append_event(journal, event)
            original_size = journal.stat().st_size
            append_event(journal, dict(event))
            self.assertEqual(journal.stat().st_size, original_size)
            with self.assertRaisesRegex(MT5JournalError, "event_id"):
                append_event(journal, dict(event, bid="2649.99"))
            self.assertEqual(replay_journal(journal), [event])


class JournalStateIntegrityTests(unittest.TestCase):
    def test_conflicting_request_state_reuse_of_event_id_is_rejected(self):
        prepared_row = prepared()
        bound_row = ack(kind="ORDER_BOUND")
        final_row = ack(event_id="EV-4", kind="REQUEST_STATE")
        final_row["state"] = "finalized"
        conflicting = dict(final_row, state="cancelled")

        with self.assertRaisesRegex(MT5JournalError, "event_id"):
            recover_mt5_demo_journal([
                prepared_row, bound_row, final_row, conflicting
            ])


class JournalWireCompatibilityTests(unittest.TestCase):
    def test_python_writer_matches_mql5_golden_wire_vector(self):
        """Keep exact bytes stable for an independent MQL5 implementation."""
        import tempfile
        from mt5_execution_journal import append_event, replay_journal

        event = {
            "event_id": "WIRE-1",
            "event_type": "REQUEST_PREPARED",
            "event_time_utc": "2026-12-28T00:00:00Z",
            "server_utc_offset_seconds": "0",
            "deal_time_utc": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "",
        }
        expected = (
            b"000000eb:"
            b"6f57fa8898fd0e2b250702c7169341d4bcfbde21923b25e98e3c5108b3e3bb3f:"
            b'{"event":{"deal_server_utc_offset_seconds":"","deal_time_utc":"","deal_time_utc_status":"","event_id":"WIRE-1","event_time_utc":"2026-12-28T00:00:00Z","event_type":"REQUEST_PREPARED","server_utc_offset_seconds":"0"},"schema_version":2}\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            journal_path = Path(directory) / "wire-vector.journal"
            append_event(journal_path, event)
            self.assertEqual(journal_path.read_bytes(), expected)
            self.assertEqual(replay_journal(journal_path), [event])


class JournalTornTailAppendTests(unittest.TestCase):
    def test_append_refuses_to_write_behind_incomplete_final_record(self):
        """A torn tail must not become interior corruption after a later append."""
        import tempfile
        from pathlib import Path
        from mt5_execution_journal import append_event, replay_journal

        event = prepared()
        second = prepared(
            event_id="EV-SECOND",
            local_id="REQ-SECOND",
            client_tag="RAVA-REQ-0002",
        )
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "execution.journal"
            append_event(journal, event)
            with journal.open("ab") as handle:
                handle.write(b"00000040:deadbeef")
            original = journal.read_bytes()

            with self.assertRaisesRegex(MT5JournalError, "incomplete|torn|tail"):
                append_event(journal, second)

            self.assertEqual(journal.read_bytes(), original)
            self.assertEqual(replay_journal(journal), [event])
