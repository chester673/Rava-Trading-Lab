"""Exact MT5 history reconciliation tests; no heuristic identity matching."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

import mt5_execution_journal as journal


def prepared():
    return {
        "event_id": "EV-1", "event_type": "REQUEST_PREPARED",
        "event_time_utc": "2026-12-28T10:00:00Z",
        "local_request_id": "REQ-1", "client_tag": "RAVA-REQ-0001",
        "order_id": "", "deal_id": "", "request_time_utc": "2026-12-28T10:00:00Z",
        "broker": "Broker-A", "account_type": "ECN", "account_mode": "demo",
        "symbol": "XAUUSD", "side": "buy", "role": "entry",
        "bid": "2650.00", "ask": "2650.20",
        "requested_volume_lots": "0.01", "pip_size": "0.01",
        "session": "London", "volatility_regime": "normal",
        "fill_price": "", "fill_volume_lots": "", "deal_time_msc": "",
    }


def accepted():
    row = prepared()
    row.update({
        "event_id": "EV-2", "event_type": "ORDER_ACCEPTED",
        "event_time_utc": "2026-12-28T10:00:01Z",
        "order_id": "ORDER-1", "client_tag": "RAVA-REQ-0001",
    })
    for field in ("request_time_utc", "broker", "account_type", "account_mode",
                  "symbol", "side", "role", "bid", "ask",
                  "requested_volume_lots", "pip_size", "session",
                  "volatility_regime", "fill_price", "fill_volume_lots",
                  "deal_time_msc"):
        if field not in ("client_tag", "order_id"):
            row[field] = ""
    return row


def order(ticket="ORDER-1", comment="RAVA-REQ-0001", volume="0.01", state="active"):
    return {
        "ticket": ticket, "comment": comment, "symbol": "XAUUSD",
        "side": "buy", "volume_lots": volume, "state": state,
    }


def deal(ticket="DEAL-1", order_ticket="ORDER-1", price="2650.25", volume="0.01"):
    return {
        "ticket": ticket, "order_ticket": order_ticket, "symbol": "XAUUSD",
        "side": "buy", "price": price, "volume_lots": volume,
        "time_msc": 1798452001000,
    }


class MT5JournalReconciliationTests(unittest.TestCase):
    def reconcile(self, events, orders, deals):
        function = getattr(journal, "reconcile_execution_history", None)
        self.assertTrue(
            callable(function),
            "reconcile_execution_history must reconcile exact MT5 order/deal history",
        )
        return function(
            events, orders, deals,
            observed_at_utc="2026-12-28T11:00:00Z",
        )

    def test_recovers_order_only_by_exact_unique_client_tag(self):
        result = self.reconcile([prepared()], [order()], [])
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["unresolved_local_request_ids"], [])
        recovered = [event for event in result["new_events"]
                     if event["event_type"] == "ORDER_RECOVERED"]
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0]["order_id"], "ORDER-1")
        self.assertEqual(recovered[0]["client_tag"], "RAVA-REQ-0001")

    def test_recovered_deal_keeps_raw_server_time_and_separate_observation_time(self):
        result = self.reconcile(
            [prepared(), accepted()],
            [order()],
            [deal()],
        )
        self.assertEqual(result["status"], "recovered")
        recovered_deal = next(
            event for event in result["new_events"]
            if event["event_type"] == "DEAL_RECORDED"
        )
        self.assertEqual(recovered_deal["event_time_utc"], "2026-12-28T11:00:00Z")
        self.assertEqual(recovered_deal["deal_time_msc"], "1798452001000")
        self.assertEqual(recovered_deal["deal_time_utc"], "")
        self.assertEqual(recovered_deal["deal_server_utc_offset_seconds"], "")
        self.assertEqual(recovered_deal["deal_time_utc_status"], "unknown")
        self.assertEqual(result["new_fill_rows"][0]["timestamp"], "2026-12-28T11:00:00Z")

    def test_leaves_request_unresolved_when_exact_tag_has_no_match(self):
        result = self.reconcile([prepared()], [], [])
        self.assertEqual(result["status"], "unresolved")
        self.assertEqual(result["unresolved_local_request_ids"], ["REQ-1"])
        self.assertEqual(result["new_events"], [])
        self.assertEqual(result["new_fill_rows"], [])

    def test_halts_when_exact_tag_matches_multiple_orders(self):
        result = self.reconcile(
            [prepared()],
            [order(ticket="ORDER-1"), order(ticket="ORDER-2")],
            [],
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("ambiguous", result["halt_reason"].lower())
        self.assertEqual(result["new_events"], [])

    def test_does_not_emit_a_deal_already_present_in_journal(self):
        result = self.reconcile(
            [prepared(), accepted(), {
                **prepared(),
                "event_id": "EV-3", "event_type": "FILL_CAPTURED",
                "event_time_utc": "2026-12-28T10:00:02Z",
                "order_id": "ORDER-1", "deal_id": "DEAL-1",
                "fill_price": "2650.25", "fill_volume_lots": "0.01",
                "deal_time_msc": "1798452001000",
            }],
            [order()],
            [deal()],
        )
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["new_fill_rows"], [])
        self.assertFalse(any(
            event["event_type"] == "FILL_CAPTURED"
            for event in result["new_events"]
        ))

    def test_halts_when_existing_deal_ticket_has_conflicting_fill_data(self):
        result = self.reconcile(
            [prepared(), accepted(), {
                **prepared(),
                "event_id": "EV-3", "event_type": "FILL_CAPTURED",
                "event_time_utc": "2026-12-28T10:00:02Z",
                "order_id": "ORDER-1", "deal_id": "DEAL-1",
                "fill_price": "2650.25", "fill_volume_lots": "0.01",
                "deal_time_msc": "1798452001000",
            }],
            [order()],
            [deal(price="2651.00")],
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("deal", result["halt_reason"].lower())
        self.assertEqual(result["new_fill_rows"], [])


    def test_recovers_multiple_partial_fills_for_one_order_independently(self):
        result = self.reconcile(
            [prepared(), accepted()],
            [order()],
            [
                deal(ticket="DEAL-1", volume="0.004"),
                deal(ticket="DEAL-2", price="2650.26", volume="0.003"),
                deal(ticket="DEAL-3", price="2650.19", volume="0.003"),
            ],
        )
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(len(result["new_fill_rows"]), 3)
        self.assertEqual(
            [row["deal_id"] for row in result["new_fill_rows"]],
            ["DEAL-1", "DEAL-2", "DEAL-3"],
        )
        self.assertAlmostEqual(
            sum(float(row["volume_lots"]) for row in result["new_fill_rows"]),
            0.01,
        )

    def test_halts_when_recovered_partial_fills_exceed_requested_volume(self):
        result = self.reconcile(
            [prepared(), accepted()],
            [order()],
            [
                deal(ticket="DEAL-1", volume="0.006"),
                deal(ticket="DEAL-2", price="2650.26", volume="0.006"),
            ],
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("volume", result["halt_reason"].lower())
        self.assertEqual(result["new_fill_rows"], [])

    def test_halts_when_finalized_order_has_underfilled_volume(self):
        finalized = accepted()
        finalized.update({
            "event_id": "EV-3",
            "event_type": "ORDER_FINALIZED",
            "event_time_utc": "2026-12-28T10:00:05Z",
        })
        result = self.reconcile(
            [prepared(), accepted(), finalized],
            [order()],
            [deal(ticket="DEAL-1", volume="0.004")],
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("volume", result["halt_reason"].lower())
        self.assertEqual(result["new_fill_rows"], [])


    def test_does_not_duplicate_canonical_deal_recorded_event(self):
        canonical_order = accepted()
        canonical_order["event_type"] = "ORDER_BOUND"
        canonical_fill = {
            **prepared(),
            "event_id": "EV-3", "event_type": "DEAL_RECORDED",
            "event_time_utc": "2026-12-28T10:00:02Z",
            "order_id": "ORDER-1", "deal_id": "DEAL-1",
            "fill_price": "2650.25", "fill_volume_lots": "0.01",
            "deal_time_msc": "1798452001000",
        }
        result = self.reconcile(
            [prepared(), canonical_order, canonical_fill],
            [order()],
            [deal()],
        )
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["new_fill_rows"], [])
        self.assertFalse(any(
            event.get("deal_id") == "DEAL-1" for event in result["new_events"]
        ))

    def test_canonical_request_state_finalization_enforces_full_fill_volume(self):
        canonical_order = accepted()
        canonical_order["event_type"] = "ORDER_BOUND"
        finalized = accepted()
        finalized.update({
            "event_id": "EV-3", "event_type": "REQUEST_STATE",
            "event_time_utc": "2026-12-28T10:00:05Z",
            "state": "finalized",
        })
        result = self.reconcile(
            [prepared(), canonical_order, finalized],
            [order()],
            [deal(volume="0.004")],
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("volume", result["halt_reason"].lower())

    def test_keeps_nonfinalized_partial_order_recoverable(self):
        result = self.reconcile(
            [prepared(), accepted()],
            [order()],
            [deal(ticket="DEAL-1", volume="0.004")],
        )
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(len(result["new_fill_rows"]), 1)
        self.assertAlmostEqual(
            float(result["new_fill_rows"][0]["volume_lots"]), 0.004
        )



def v3_entry_recovery_events():
    request = prepared()
    request.update({
        "event_id": "EV-V3-PREP", "event_time_utc": "2026-12-28T10:00:00Z",
        "server_utc_offset_seconds": "0", "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "", "deal_time_utc_status": "",
        "position_id": "", "deal_reason": "", "deal_reason_code": "",
        "exit_local_request_id": "", "parent_local_request_id": "",
    })
    binding = dict(request)
    binding.update({
        "event_id": "EV-V3-BOUND", "event_type": "ORDER_BOUND",
        "event_time_utc": "2026-12-28T10:00:01Z", "order_id": "10001",
    })
    for field in (
        "request_time_utc", "broker", "account_type", "account_mode", "symbol",
        "side", "role", "bid", "ask", "requested_volume_lots", "pip_size",
        "session", "volatility_regime", "fill_price", "fill_volume_lots",
        "deal_time_msc", "server_utc_offset_seconds", "deal_time_utc",
        "deal_server_utc_offset_seconds", "deal_time_utc_status",
    ):
        binding[field] = ""
    return [request, binding]


class MT5V3HistoryReconciliationTests(unittest.TestCase):
    def test_recovered_entry_deal_carries_broker_position_identifier(self):
        broker_entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(),
            [order(ticket="10001", state="filled")],
            [broker_entry],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "recovered", result["halt_reason"])
        recovered = next(
            event for event in result["new_events"]
            if event["event_type"] == "DEAL_RECORDED"
        )
        self.assertEqual(recovered["position_id"], "9001")


    def test_recovers_broker_generated_exit_by_exact_position_lineage(self):
        broker_entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        broker_exit = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.01",
            "time_msc": 1798452300000, "entry_type": "out",
            "position_id": "9001", "reason_code": "4",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(),
            [order(ticket="10001", state="filled")],
            [broker_entry, broker_exit],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "recovered", result["halt_reason"])
        exits = [
            event for event in result["new_events"]
            if event["event_type"] == "POSITION_EXIT_RECORDED"
        ]
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0]["local_request_id"], "REQ-1")
        self.assertEqual(exits[0]["position_id"], "9001")
        self.assertEqual(exits[0]["order_id"], "50001")
        self.assertEqual(exits[0]["deal_id"], "40001")
        self.assertEqual(exits[0]["deal_reason"], "sl")
        self.assertEqual(exits[0]["deal_reason_code"], "4")
        self.assertEqual(result["new_exit_rows"][0]["exit_deal_id"], "40001")


    def test_recovers_multiple_partial_broker_exits_independently(self):
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        exits = [
            {
                "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
                "side": "sell", "price": "2652.00", "volume_lots": "0.004",
                "time_msc": 1798452300000, "entry_type": "out",
                "position_id": "9001", "reason_code": "5",
            },
            {
                "ticket": "40002", "order_ticket": "50002", "symbol": "XAUUSD",
                "side": "sell", "price": "2653.00", "volume_lots": "0.006",
                "time_msc": 1798452301000, "entry_type": "out",
                "position_id": "9001", "reason_code": "5",
            },
        ]
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(), [order(ticket="10001", state="filled")],
            [entry, *exits], observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "recovered", result["halt_reason"])
        exit_events = [e for e in result["new_events"] if e["event_type"] == "POSITION_EXIT_RECORDED"]
        self.assertEqual([e["deal_id"] for e in exit_events], ["40001", "40002"])
        self.assertEqual(len(result["new_exit_rows"]), 2)

    def test_timed_exit_recovery_requires_and_preserves_exact_parent_binding(self):
        events = v3_entry_recovery_events()
        entry_event = dict(events[0])
        entry_event.update({
            "event_id": "EV-ENTRY-DEAL", "event_type": "DEAL_RECORDED",
            "event_time_utc": "2026-12-28T10:00:01Z", "order_id": "10001",
            "deal_id": "30001", "fill_price": "2650.25",
            "fill_volume_lots": "0.01", "deal_time_msc": "1798452001000",
            "position_id": "9001", "server_utc_offset_seconds": "",
            "deal_time_utc": "", "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
        })
        timed = dict(events[0])
        timed.update({
            "event_id": "EV-TIMED-PREP", "local_request_id": "REQ-EXIT",
            "client_tag": "RAVA-TIMED-EXIT", "request_time_utc": "2026-12-28T10:00:02Z",
            "side": "sell", "role": "timed_exit", "requested_volume_lots": "0.01",
            "position_id": "9001", "parent_local_request_id": "REQ-1",
        })
        timed_bound = dict(timed)
        timed_bound.update({
            "event_id": "EV-TIMED-BOUND", "event_type": "ORDER_BOUND",
            "event_time_utc": "2026-12-28T10:00:03Z", "order_id": "50001",
        })
        for field in (
            "request_time_utc", "broker", "account_type", "account_mode", "symbol",
            "side", "role", "bid", "ask", "requested_volume_lots", "pip_size",
            "session", "volatility_regime", "fill_price", "fill_volume_lots",
            "deal_time_msc", "server_utc_offset_seconds", "deal_time_utc",
            "deal_server_utc_offset_seconds", "deal_time_utc_status",
            "position_id", "deal_reason", "deal_reason_code",
            "exit_local_request_id", "parent_local_request_id",
        ):
            timed_bound[field] = ""
        timed_bound["client_tag"] = "RAVA-TIMED-EXIT"
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        exit_deal = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.01",
            "time_msc": 1798452300000, "entry_type": "out",
            "position_id": "9001", "reason_code": "3",
        }
        timed_order = {
            "ticket": "50001", "comment": "RAVA-TIMED-EXIT", "symbol": "XAUUSD",
            "side": "sell", "volume_lots": "0.01", "state": "filled",
        }
        result = journal.reconcile_execution_history(
            events + [entry_event, timed, timed_bound],
            [order(ticket="10001", state="filled"), timed_order],
            [entry, exit_deal], observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "recovered", result["halt_reason"])
        exit_event = next(e for e in result["new_events"] if e["event_type"] == "POSITION_EXIT_RECORDED")
        self.assertEqual(exit_event["exit_local_request_id"], "REQ-EXIT")


    def test_rejects_recovered_exit_volume_above_position_entry_volume(self):
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        exit_deal = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.011",
            "time_msc": 1798452300000, "entry_type": "out",
            "position_id": "9001", "reason_code": "4",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(), [order(ticket="10001", state="filled")],
            [entry, exit_deal], observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("exit volume", result["halt_reason"].lower())
        self.assertEqual(result["new_exit_rows"], [])


    def test_rejects_unsupported_inout_and_close_by_deals_for_owned_position(self):
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        for unsupported_type in ("inout", "out_by"):
            with self.subTest(entry_type=unsupported_type):
                unsupported = {
                    "ticket": "40002", "order_ticket": "60002", "symbol": "XAUUSD",
                    "side": "sell", "price": "2648.00", "volume_lots": "0.01",
                    "time_msc": 1798452300000, "entry_type": unsupported_type,
                    "position_id": "9001", "reason_code": "4",
                }
                result = journal.reconcile_execution_history(
                    v3_entry_recovery_events(), [order(ticket="10001", state="filled")],
                    [entry, unsupported], observed_at_utc="2026-12-28T11:00:00Z",
                )
                self.assertEqual(result["status"], "halted")
                self.assertIn("unsupported", result["halt_reason"].lower())


    def test_v3_recovery_rejects_deal_history_without_explicit_entry_type(self):
        incomplete_entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "position_id": "9001",
            "reason_code": "0",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(),
            [order(ticket="10001", state="filled")],
            [incomplete_entry],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("entry type", result["halt_reason"].lower())
        self.assertEqual(result["new_events"], [])


    def test_v3_recovery_rejects_owned_exit_without_explicit_entry_type(self):
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        incomplete_exit = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.01",
            "time_msc": 1798452300000, "position_id": "9001",
            "reason_code": "4",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(),
            [order(ticket="10001", state="filled")],
            [entry, incomplete_exit],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("entry type", result["halt_reason"].lower())
        self.assertEqual(result["new_exit_rows"], [])


    def test_v3_recovery_rejects_unknown_entry_type_for_owned_position(self):
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        unknown_deal = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.01",
            "time_msc": 1798452300000, "entry_type": "future_exit_type",
            "position_id": "9001", "reason_code": "4",
        }
        result = journal.reconcile_execution_history(
            v3_entry_recovery_events(),
            [order(ticket="10001", state="filled")],
            [entry, unknown_deal],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("entry type", result["halt_reason"].lower())
        self.assertEqual(result["new_exit_rows"], [])


    def test_timed_exit_recovery_rejects_deal_without_exact_position_lineage(self):
        events = v3_entry_recovery_events()
        entry_event = dict(events[0])
        entry_event.update({
            "event_id": "EV-ENTRY-DEAL", "event_type": "DEAL_RECORDED",
            "event_time_utc": "2026-12-28T10:00:01Z", "order_id": "10001",
            "deal_id": "30001", "fill_price": "2650.25",
            "fill_volume_lots": "0.01", "deal_time_msc": "1798452001000",
            "position_id": "9001", "server_utc_offset_seconds": "",
            "deal_time_utc": "", "deal_server_utc_offset_seconds": "",
            "deal_time_utc_status": "unknown",
        })
        timed = dict(events[0])
        timed.update({
            "event_id": "EV-TIMED-PREP", "local_request_id": "REQ-EXIT",
            "client_tag": "RAVA-TIMED-EXIT", "request_time_utc": "2026-12-28T10:00:02Z",
            "side": "sell", "role": "timed_exit", "requested_volume_lots": "0.01",
            "position_id": "9001", "parent_local_request_id": "REQ-1",
        })
        timed_bound = dict(timed)
        timed_bound.update({
            "event_id": "EV-TIMED-BOUND", "event_type": "ORDER_BOUND",
            "event_time_utc": "2026-12-28T10:00:03Z", "order_id": "50001",
        })
        for field in (
            "request_time_utc", "broker", "account_type", "account_mode", "symbol",
            "side", "role", "bid", "ask", "requested_volume_lots", "pip_size",
            "session", "volatility_regime", "fill_price", "fill_volume_lots",
            "deal_time_msc", "server_utc_offset_seconds", "deal_time_utc",
            "deal_server_utc_offset_seconds", "deal_time_utc_status",
            "position_id", "deal_reason", "deal_reason_code",
            "exit_local_request_id", "parent_local_request_id",
        ):
            timed_bound[field] = ""
        timed_bound["client_tag"] = "RAVA-TIMED-EXIT"
        entry = {
            "ticket": "30001", "order_ticket": "10001", "symbol": "XAUUSD",
            "side": "buy", "price": "2650.25", "volume_lots": "0.01",
            "time_msc": 1798452001000, "entry_type": "in",
            "position_id": "9001", "reason_code": "0",
        }
        timed_exit_deal = {
            "ticket": "40001", "order_ticket": "50001", "symbol": "XAUUSD",
            "side": "sell", "price": "2648.00", "volume_lots": "0.01",
            "time_msc": 1798452300000, "entry_type": "out",
            "position_id": "9999", "reason_code": "3",
        }
        timed_order = {
            "ticket": "50001", "comment": "RAVA-TIMED-EXIT", "symbol": "XAUUSD",
            "side": "sell", "volume_lots": "0.01", "state": "filled",
        }
        result = journal.reconcile_execution_history(
            events + [entry_event, timed, timed_bound],
            [order(ticket="10001", state="filled"), timed_order],
            [entry, timed_exit_deal],
            observed_at_utc="2026-12-28T11:00:00Z",
        )
        self.assertEqual(result["status"], "halted")
        self.assertIn("position", result["halt_reason"].lower())
        self.assertEqual(result["new_exit_rows"], [])


if __name__ == "__main__":
    unittest.main()
