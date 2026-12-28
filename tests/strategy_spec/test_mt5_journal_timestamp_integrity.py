"""Behavioral tests for MT5 journal schema-v2 timestamp provenance."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import (
    MT5JournalError,
    append_event,
    recover_mt5_demo_journal,
    replay_journal,
)


def base_event(event_id, event_type, **overrides):
    row = {
        "event_id": event_id,
        "event_type": event_type,
        "event_time_utc": "2026-12-27T10:00:01Z",
        "local_request_id": "REQ-1",
        "client_tag": "",
        "order_id": "",
        "deal_id": "",
        "request_time_utc": "",
        "broker": "",
        "account_type": "",
        "account_mode": "",
        "symbol": "",
        "side": "",
        "role": "",
        "bid": "",
        "ask": "",
        "requested_volume_lots": "",
        "pip_size": "",
        "session": "",
        "volatility_regime": "",
        "fill_price": "",
        "fill_volume_lots": "",
        "deal_time_msc": "",
        "state": "",
    }
    row.update(overrides)
    return row


def prepared_v1():
    return base_event(
        "EV-1", "REQUEST_PREPARED",
        event_time_utc="2026-12-27T10:00:00Z",
        local_request_id="REQ-1",
        client_tag="RAVA-REQ-0001",
        request_time_utc="2026-12-27T10:00:00Z",
        broker="Broker-A",
        account_type="ECN",
        account_mode="demo",
        symbol="XAUUSD",
        side="buy",
        role="entry",
        bid="2650.00",
        ask="2650.20",
        requested_volume_lots="0.01",
        pip_size="0.01",
        session="London",
        volatility_regime="normal",
    )


def order_bound_v1():
    return base_event(
        "EV-2", "ORDER_BOUND",
        event_time_utc="2026-12-27T10:00:00Z",
        client_tag="RAVA-REQ-0001",
        order_id="ORDER-1",
    )


def deal_v1():
    return base_event(
        "EV-3", "DEAL_RECORDED",
        event_time_utc="2026-12-27T10:00:01Z",
        order_id="ORDER-1",
        deal_id="DEAL-1",
        fill_price="2650.25",
        fill_volume_lots="0.01",
        deal_time_msc="1798365601000",
    )


def with_v2_metadata(event, *, request_offset="", deal_utc="",
                     deal_offset="", utc_status=""):
    result = dict(event)
    result.update({
        "server_utc_offset_seconds": request_offset,
        "deal_time_utc": deal_utc,
        "deal_server_utc_offset_seconds": deal_offset,
        "deal_time_utc_status": utc_status,
    })
    return result


def framed_record(event, version):
    payload = json.dumps(
        {"event": event, "schema_version": version},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return (
        f"{len(payload):08x}:".encode("ascii")
        + hashlib.sha256(payload).hexdigest().encode("ascii")
        + b":"
        + payload
        + bytes((10,))
    )


class MT5JournalTimestampIntegrityTests(unittest.TestCase):
    def test_existing_v1_journal_replays_without_fabricating_deal_utc(self):
        rows = [prepared_v1(), order_bound_v1(), deal_v1()]
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "legacy-v1.journal"
            journal.write_bytes(b"".join(framed_record(row, 1) for row in rows))
            replayed = replay_journal(journal)

        result = recover_mt5_demo_journal(replayed)
        fill = result["fill_rows"][0]
        self.assertEqual(fill["timestamp"], "2026-12-27T10:00:01Z")
        self.assertEqual(fill["deal_time_msc"], "1798365601000")
        self.assertEqual(fill.get("deal_time_utc"), "")
        self.assertEqual(fill.get("deal_server_utc_offset_seconds"), "")
        self.assertEqual(fill.get("deal_time_utc_status"), "unknown")

    def test_schema_v1_record_rejects_v2_timestamp_metadata(self):
        event = with_v2_metadata(prepared_v1(), request_offset="0")
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "wrong-version.journal"
            journal.write_bytes(framed_record(event, 1))
            with self.assertRaisesRegex(MT5JournalError, "schema-v1"):
                replay_journal(journal)

    def test_mixed_v1_and_v2_records_replay_in_append_order(self):
        bound = with_v2_metadata(order_bound_v1())
        deal = with_v2_metadata(
            deal_v1(),
            deal_utc="2026-12-27T09:00:01Z",
            deal_offset="3600",
            utc_status="observed",
        )
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "mixed.journal"
            journal.write_bytes(
                framed_record(prepared_v1(), 1)
                + framed_record(bound, 2)
                + framed_record(deal, 2)
            )
            try:
                replayed = replay_journal(journal)
            except MT5JournalError as exc:
                self.fail(f"mixed v1/v2 journal should replay: {exc}")

        self.assertEqual([row["event_id"] for row in replayed],
                         ["EV-1", "EV-2", "EV-3"])
        result = recover_mt5_demo_journal(replayed)
        fill = result["fill_rows"][0]
        self.assertEqual(fill["timestamp"], "2026-12-27T10:00:01Z")
        self.assertEqual(fill.get("deal_time_utc"), "2026-12-27T09:00:01Z")
        self.assertEqual(fill.get("deal_server_utc_offset_seconds"), "3600")
        self.assertEqual(fill.get("deal_time_utc_status"), "observed")

    def test_new_appends_use_schema_v2_and_sorted_event_keys(self):
        event = with_v2_metadata(prepared_v1(), request_offset="3600")
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "new.journal"
            append_event(journal, event)
            raw = journal.read_bytes()
            replayed = replay_journal(journal)
        header_end = raw.index(b":", 9) + 1
        payload_length = int(raw[:8], 16)
        payload = json.loads(raw[header_end:header_end + payload_length])
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(list(payload["event"]), sorted(payload["event"]))
        self.assertEqual(replayed, [event])

    def test_observed_deal_utc_preserves_millisecond_precision(self):
        rows = [
            with_v2_metadata(prepared_v1(), request_offset="3600"),
            with_v2_metadata(order_bound_v1()),
            with_v2_metadata(
                deal_v1(),
                deal_utc="2026-12-27T09:00:01.123Z",
                deal_offset="3600",
                utc_status="observed",
            ),
        ]
        rows[2]["deal_time_msc"] = "1798365601123"
        result = recover_mt5_demo_journal(rows)
        self.assertEqual(
            result["fill_rows"][0]["deal_time_utc"],
            "2026-12-27T09:00:01.123Z",
        )

    def test_unknown_deal_rejects_noncanonical_raw_server_milliseconds(self):
        rows = [
            with_v2_metadata(prepared_v1(), request_offset="3600"),
            with_v2_metadata(order_bound_v1()),
            with_v2_metadata(deal_v1(), utc_status="unknown"),
        ]
        for raw_msc in ("01798365601000", " 1798365601000"):
            with self.subTest(raw_msc=raw_msc):
                rows[2]["deal_time_msc"] = raw_msc
                with self.assertRaises(MT5JournalError):
                    recover_mt5_demo_journal(rows)

    def test_legacy_v1_event_retry_remains_idempotent_after_upgrade(self):
        event = prepared_v1()
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "legacy-retry.journal"
            journal.write_bytes(framed_record(event, 1))
            original_size = journal.stat().st_size
            append_event(journal, event)
            self.assertEqual(journal.stat().st_size, original_size)
            self.assertEqual(replay_journal(journal), [event])

    def test_idempotent_retry_does_not_bypass_a_torn_journal_tail(self):
        event = with_v2_metadata(prepared_v1(), request_offset="3600")
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "torn-retry.journal"
            journal.write_bytes(framed_record(event, 2) + b"0000")
            with self.assertRaisesRegex(MT5JournalError, "incomplete final"):
                append_event(journal, event)

    def test_request_offset_must_be_a_bounded_canonical_integer(self):
        for invalid in ("50401", "-50401", "3600.0", "03", "+3600", ""):
            with self.subTest(offset=invalid):
                event = with_v2_metadata(prepared_v1(), request_offset=invalid)
                with self.assertRaises(MT5JournalError):
                    recover_mt5_demo_journal([event])

    def test_observed_deal_requires_canonical_utc_and_valid_offset(self):
        valid_request = with_v2_metadata(prepared_v1(), request_offset="3600")
        bound = with_v2_metadata(order_bound_v1())
        invalid_deals = (
            with_v2_metadata(
                deal_v1(), deal_utc="2026-12-27 09:00:01",
                deal_offset="3600", utc_status="observed",
            ),
            with_v2_metadata(
                deal_v1(), deal_utc="2026-12-27T09:00:01Z",
                deal_offset="", utc_status="observed",
            ),
            with_v2_metadata(
                deal_v1(), deal_utc="2026-12-27T09:00:01Z",
                deal_offset="50401", utc_status="observed",
            ),
        )
        for event in invalid_deals:
            with self.subTest(event=event):
                with self.assertRaises(MT5JournalError):
                    recover_mt5_demo_journal([valid_request, bound, event])

    def test_unknown_recovered_deal_keeps_raw_time_and_empty_utc_metadata(self):
        rows = [
            with_v2_metadata(prepared_v1(), request_offset="3600"),
            with_v2_metadata(order_bound_v1()),
            with_v2_metadata(deal_v1(), utc_status="unknown"),
        ]
        result = recover_mt5_demo_journal(rows)
        fill = result["fill_rows"][0]
        self.assertEqual(fill["deal_time_msc"], "1798365601000")
        self.assertEqual(fill.get("deal_time_utc"), "")
        self.assertEqual(fill.get("deal_server_utc_offset_seconds"), "")
        self.assertEqual(fill.get("deal_time_utc_status"), "unknown")

    def test_unknown_status_rejects_fabricated_execution_utc(self):
        rows = [
            with_v2_metadata(prepared_v1(), request_offset="3600"),
            with_v2_metadata(order_bound_v1()),
            with_v2_metadata(
                deal_v1(), deal_utc="2026-12-27T09:00:01Z",
                deal_offset="3600", utc_status="unknown",
            ),
        ]
        with self.assertRaises(MT5JournalError):
            recover_mt5_demo_journal(rows)

    def test_v2_prepared_event_requires_request_offset(self):
        with self.assertRaises(MT5JournalError):
            recover_mt5_demo_journal([
                with_v2_metadata(prepared_v1(), request_offset="")
            ])


    def test_replay_rejects_noncanonical_schema_v2_event_key_order(self):
        event = with_v2_metadata(prepared_v1(), request_offset="3600")
        noncanonical_event = dict(reversed(list(event.items())))
        payload = json.dumps(
            {"event": noncanonical_event, "schema_version": 2},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        framed = (
            f"{len(payload):08x}:".encode("ascii")
            + hashlib.sha256(payload).hexdigest().encode("ascii")
            + b":"
            + payload
            + bytes((10,))
        )
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "noncanonical-order.journal"
            journal.write_bytes(framed)
            with self.assertRaises(MT5JournalError):
                replay_journal(journal)

    def test_semantic_replay_rejects_unknown_schema_v2_event_fields(self):
        event = with_v2_metadata(prepared_v1(), request_offset="3600")
        event["unexpected_metadata"] = "must-not-be-ignored"
        with self.assertRaises(MT5JournalError):
            recover_mt5_demo_journal([event])

    def test_semantic_replay_rejects_non_string_optional_event_fields(self):
        event = with_v2_metadata(prepared_v1(), request_offset="3600")
        event["state"] = 7
        with self.assertRaises(MT5JournalError):
            recover_mt5_demo_journal([event])


if __name__ == "__main__":
    unittest.main()
