"""Behavioral tests for MT5 v3 position-linked broker exit reconciliation."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import (
    MT5JournalError, append_event, recover_mt5_demo_journal,
    replay_journal, write_recovered_csvs,
)


def v3_event(event_id, event_type, local_id="REQ-1", **overrides):
    row = {
        "event_id": event_id,
        "event_type": event_type,
        "event_time_utc": "2026-12-28T10:00:00Z",
        "local_request_id": local_id,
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
        "server_utc_offset_seconds": "",
        "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "",
        "deal_time_utc_status": "",
        "position_id": "",
        "deal_reason": "",
        "deal_reason_code": "",
        "exit_local_request_id": "",
        "parent_local_request_id": "",
    }
    row.update(overrides)
    return row


def entry_journal(volume="0.10", position_id="9001"):
    prepared = v3_event(
        "EV-PREP", "REQUEST_PREPARED",
        client_tag="RAVA-ENTRY-1",
        request_time_utc="2026-12-28T10:00:00Z",
        broker="Broker-A", account_type="ECN", account_mode="demo",
        symbol="XAUUSD", side="buy", role="entry",
        bid="2650.00", ask="2650.20", requested_volume_lots=volume,
        pip_size="0.01", session="London", volatility_regime="normal",
        server_utc_offset_seconds="0",
    )
    bound = v3_event(
        "EV-BOUND", "ORDER_BOUND", client_tag="RAVA-ENTRY-1",
        order_id="10001",
    )
    entry = v3_event(
        "EV-ENTRY-DEAL", "DEAL_RECORDED",
        event_time_utc="2026-12-28T10:00:01Z",
        order_id="10001", deal_id="30001",
        fill_price="2650.21", fill_volume_lots=volume,
        deal_time_msc="1798452001000",
        deal_time_utc="2026-12-28T10:00:01Z",
        deal_server_utc_offset_seconds="0",
        deal_time_utc_status="observed",
        position_id=position_id,
    )
    return [prepared, bound, entry]


def exit_event(*, event_id="EV-EXIT", deal_id="40001",
               order_id="50001", position_id="9001",
               volume="0.10", reason="sl", reason_code="4",
               local_id="REQ-1", side="sell", exit_local_request_id=""):
    return v3_event(
        event_id, "POSITION_EXIT_RECORDED", local_id=local_id,
        event_time_utc="2026-12-28T10:05:00Z",
        order_id=order_id, deal_id=deal_id, side=side,
        fill_price="2648.00", fill_volume_lots=volume,
        deal_time_msc="1798452300000",
        deal_time_utc="2026-12-28T10:05:00Z",
        deal_server_utc_offset_seconds="0",
        deal_time_utc_status="observed",
        position_id=position_id,
        deal_reason=reason,
        deal_reason_code=reason_code,
        exit_local_request_id=exit_local_request_id,
    )


class MT5PositionExitLineageV3Tests(unittest.TestCase):
    def test_broker_stop_loss_is_an_independent_exit_linked_by_position_id(self):
        result = recover_mt5_demo_journal(entry_journal() + [exit_event()])

        self.assertEqual(len(result["fill_rows"]), 1)
        self.assertEqual(result["fill_rows"][0]["deal_id"], "30001")
        self.assertEqual(result["fill_rows"][0]["position_id"], "9001")
        self.assertEqual(len(result["exit_rows"]), 1)
        exit_row = result["exit_rows"][0]
        self.assertEqual(exit_row["position_id"], "9001")
        self.assertEqual(exit_row["entry_local_request_id"], "REQ-1")
        self.assertEqual(exit_row["exit_order_id"], "50001")
        self.assertEqual(exit_row["exit_deal_id"], "40001")
        self.assertEqual(exit_row["deal_reason"], "sl")
        self.assertEqual(exit_row["deal_reason_code"], "4")
        self.assertEqual(exit_row["volume_lots"], "0.10")

    def test_take_profit_partial_exits_remain_independent_and_accumulate(self):
        events = entry_journal() + [
            exit_event(event_id="EV-TP-1", deal_id="40002",
                       order_id="50002", volume="0.04",
                       reason="tp", reason_code="5"),
            exit_event(event_id="EV-TP-2", deal_id="40003",
                       order_id="50002", volume="0.06",
                       reason="tp", reason_code="5"),
        ]
        result = recover_mt5_demo_journal(events)

        self.assertEqual([row["exit_deal_id"] for row in result["exit_rows"]],
                         ["40002", "40003"])
        self.assertAlmostEqual(
            sum(float(row["volume_lots"]) for row in result["exit_rows"]), 0.10
        )

    def test_rejects_exit_with_orphan_position_identifier(self):
        with self.assertRaisesRegex(MT5JournalError, "position"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(position_id="9999")
            ])

    def test_rejects_exit_volume_greater_than_position_entry_volume(self):
        with self.assertRaisesRegex(MT5JournalError, "volume"):
            recover_mt5_demo_journal(entry_journal(volume="0.05") + [
                exit_event(volume="0.06")
            ])

    def test_rejects_duplicate_deal_ticket_across_entry_and_exit(self):
        with self.assertRaisesRegex(MT5JournalError, "deal"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(deal_id="30001")
            ])

    def test_rejects_one_position_identifier_claimed_by_two_entry_requests(self):
        first = entry_journal()
        second = entry_journal(position_id="9001")
        second[0].update({
            "event_id": "EV-PREP-2",
            "local_request_id": "REQ-2",
            "client_tag": "RAVA-ENTRY-2",
        })
        second[1].update({
            "event_id": "EV-BOUND-2",
            "local_request_id": "REQ-2",
            "client_tag": "RAVA-ENTRY-2",
            "order_id": "10002",
        })
        second[2].update({
            "event_id": "EV-ENTRY-DEAL-2",
            "local_request_id": "REQ-2",
            "order_id": "10002",
            "deal_id": "30002",
        })
        with self.assertRaisesRegex(MT5JournalError, "position"):
            recover_mt5_demo_journal(first + second)

    def test_rejects_exit_with_non_opposite_deal_side(self):
        with self.assertRaisesRegex(MT5JournalError, "side|direction"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(side="buy")
            ])


    def test_exit_csv_is_deterministic_and_keeps_entry_csv_contracts(self):
        import csv
        import tempfile

        recovery = recover_mt5_demo_journal(entry_journal() + [exit_event()])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            requests, fills, exits = root / "requests.csv", root / "fills.csv", root / "exits.csv"
            counts = write_recovered_csvs(recovery, requests, fills, exits)
            self.assertEqual(counts, {"request_rows": 1, "fill_rows": 1, "exit_rows": 1})
            first = (requests.read_bytes(), fills.read_bytes(), exits.read_bytes())
            write_recovered_csvs(recovery, requests, fills, exits)
            second = (requests.read_bytes(), fills.read_bytes(), exits.read_bytes())
            self.assertEqual(first, second)
            with exits.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(rows[0]["position_id"], "9001")
            self.assertEqual(rows[0]["exit_order_id"], "50001")
            self.assertEqual(
                requests.read_bytes().splitlines()[0],
                b"request_time_utc,broker,account_type,account_mode,symbol,side,role,bid,ask,volume_lots,pip_size,order_id,session,volatility_regime",
            )
            self.assertEqual(
                fills.read_bytes().splitlines()[0],
                b"timestamp,broker,account_type,account_mode,symbol,session,side,execution_type,bid,ask,reference_price,fill_price,spread_price,volume_lots,pip_size,volatility_regime,deal_id,order_id,order_role,request_time_utc,deal_time_msc",
            )

    def test_exit_csv_destination_is_required_when_exit_rows_exist(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            recovery = recover_mt5_demo_journal(entry_journal() + [exit_event()])
            with self.assertRaisesRegex(MT5JournalError, "exit CSV"):
                write_recovered_csvs(recovery, root / "r.csv", root / "f.csv")



    def test_mixed_v2_and_v3_frames_replay_and_recover_position_exit(self):
        import json
        import tempfile

        events = entry_journal() + [exit_event()]
        # Keep the request and its order binding in their exact legacy v2 shape.
        legacy = [dict(events[0]), dict(events[1])]
        for row in legacy:
            for field in ("position_id", "deal_reason", "deal_reason_code", "exit_local_request_id", "parent_local_request_id"):
                row.pop(field)
        events = legacy + events[2:]
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "mixed.journal"
            for event in events:
                append_event(journal, event)
            replayed = replay_journal(journal)
            self.assertEqual(replayed, events)
            frames = journal.read_bytes().splitlines()
            first = json.loads(frames[0][74:])
            third = json.loads(frames[2][74:])
            self.assertEqual(first["schema_version"], 2)
            self.assertEqual(third["schema_version"], 3)
            result = recover_mt5_demo_journal(replayed)
            self.assertEqual(result["exit_rows"][0]["position_id"], "9001")

    def test_v3_append_rejects_missing_position_lineage_fields(self):
        import tempfile
        event = exit_event()
        event.pop("position_id")
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "invalid-v3.journal"
            with self.assertRaisesRegex(MT5JournalError, "position metadata"):
                append_event(journal, event)



    def test_timed_exit_requires_exact_parent_position_and_order_binding(self):
        entry = entry_journal()
        timed_prepared = v3_event(
            "EV-TIMED-PREP", "REQUEST_PREPARED", local_id="REQ-EXIT",
            client_tag="RAVA-TIMED-1",
            request_time_utc="2026-12-28T10:04:00Z",
            broker="Broker-A", account_type="ECN", account_mode="demo",
            symbol="XAUUSD", side="sell", role="timed_exit",
            bid="2649.00", ask="2649.20", requested_volume_lots="0.10",
            pip_size="0.01", session="London", volatility_regime="normal",
            server_utc_offset_seconds="0",
            position_id="9001", parent_local_request_id="REQ-1",
        )
        timed_bound = v3_event(
            "EV-TIMED-BOUND", "ORDER_BOUND", local_id="REQ-EXIT",
            client_tag="RAVA-TIMED-1", order_id="50004",
        )
        timed_exit = exit_event(
            order_id="50004",
            exit_local_request_id="REQ-EXIT",
        )
        result = recover_mt5_demo_journal(entry + [timed_prepared, timed_bound, timed_exit])
        self.assertEqual(result["exit_rows"][0]["exit_local_request_id"], "REQ-EXIT")

        wrong_parent = dict(timed_prepared, parent_local_request_id="REQ-OTHER")
        with self.assertRaisesRegex(MT5JournalError, "parent|lineage"):
            recover_mt5_demo_journal(entry + [wrong_parent, timed_bound, timed_exit])

        wrong_side = dict(timed_prepared, event_id="EV-TIMED-WRONG-SIDE", side="buy")
        with self.assertRaisesRegex(MT5JournalError, "side"):
            recover_mt5_demo_journal(entry + [wrong_side, timed_bound, timed_exit])



    def test_rejects_reason_token_that_conflicts_with_broker_reason_code(self):
        with self.assertRaisesRegex(MT5JournalError, "reason"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(reason="sl", reason_code="5")
            ])



    def test_multiple_entry_partial_fills_share_one_position_identifier(self):
        events = entry_journal(volume="0.10")
        events[2]["fill_volume_lots"] = "0.04"
        second_entry = dict(events[2])
        second_entry.update({
            "event_id": "EV-ENTRY-DEAL-2",
            "deal_id": "30002",
            "fill_volume_lots": "0.06",
            "deal_time_msc": "1798452002000",
            "deal_time_utc": "2026-12-28T10:00:02Z",
        })
        result = recover_mt5_demo_journal(events + [second_entry, exit_event()])
        self.assertEqual(len(result["fill_rows"]), 2)
        self.assertEqual(
            {row["position_id"] for row in result["fill_rows"]}, {"9001"}
        )
        self.assertEqual(len(result["exit_rows"]), 1)

    def test_rejects_exit_that_reuses_parent_entry_order_ticket(self):
        with self.assertRaisesRegex(MT5JournalError, "distinct broker order"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(order_id="10001")
            ])

    def test_rejects_noncanonical_exit_broker_ticket(self):
        with self.assertRaisesRegex(MT5JournalError, "canonical order"):
            recover_mt5_demo_journal(entry_journal() + [
                exit_event(order_id="not-a-ticket")
            ])



    def test_rejects_one_entry_request_mapping_to_multiple_positions(self):
        events = entry_journal(volume="0.10")
        events[2]["fill_volume_lots"] = "0.05"
        second_entry = dict(events[2])
        second_entry.update({
            "event_id": "EV-ENTRY-DEAL-OTHER-POS",
            "deal_id": "30002",
            "position_id": "9002",
            "fill_volume_lots": "0.05",
            "deal_time_msc": "1798452002000",
            "deal_time_utc": "2026-12-28T10:00:02Z",
        })
        with self.assertRaisesRegex(MT5JournalError, "multiple position"):
            recover_mt5_demo_journal(events + [second_entry])



    def test_unknown_future_broker_reason_code_is_preserved_as_other(self):
        result = recover_mt5_demo_journal(entry_journal() + [
            exit_event(reason="other", reason_code="10")
        ])
        self.assertEqual(result["exit_rows"][0]["deal_reason"], "other")
        self.assertEqual(result["exit_rows"][0]["deal_reason_code"], "10")

    def test_rejects_one_exit_order_ticket_assigned_to_multiple_positions(self):
        first = entry_journal(position_id="9001")
        second = entry_journal(position_id="9002")
        second[0].update({
            "event_id": "EV-PREP-2",
            "local_request_id": "REQ-2",
            "client_tag": "RAVA-ENTRY-2",
        })
        second[1].update({
            "event_id": "EV-BOUND-2",
            "local_request_id": "REQ-2",
            "client_tag": "RAVA-ENTRY-2",
            "order_id": "10002",
        })
        second[2].update({
            "event_id": "EV-ENTRY-DEAL-2",
            "local_request_id": "REQ-2",
            "order_id": "10002",
            "deal_id": "30002",
        })
        exits = [
            exit_event(event_id="EV-EXIT-1", deal_id="40001", order_id="50003"),
            exit_event(event_id="EV-EXIT-2", deal_id="40002", order_id="50003",
                       position_id="9002", local_id="REQ-2"),
        ]
        with self.assertRaisesRegex(MT5JournalError, "multiple positions"):
            recover_mt5_demo_journal(first + second + exits)



    def test_rejects_mixed_legacy_entry_fill_without_position_lineage(self):
        events = entry_journal()
        legacy_entry = dict(events[2])
        for field in ("position_id", "deal_reason", "deal_reason_code",
                      "exit_local_request_id", "parent_local_request_id"):
            legacy_entry.pop(field)
        later_v3_entry = dict(events[2])
        later_v3_entry.update({
            "event_id": "EV-ENTRY-DEAL-AFTER-UPGRADE",
            "deal_id": "30002",
            "fill_volume_lots": "0.01",
            "deal_time_msc": "1798452002000",
            "deal_time_utc": "2026-12-28T10:00:02Z",
        })
        with self.assertRaisesRegex(MT5JournalError, "legacy entry fill"):
            recover_mt5_demo_journal(events[:2] + [legacy_entry, later_v3_entry])



if __name__ == "__main__":
    unittest.main()
