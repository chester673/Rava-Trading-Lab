//+------------------------------------------------------------------+
//| Ordered, fail-closed native startup recovery for the MT5 EA       |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_STARTUP_MQH
#define RAVA_JOURNAL_STARTUP_MQH

#include "Rava_Journal_Csv.mqh"

struct RavaRecoveredQuoteSnapshot
{
   ulong order_id;
   double bid;
   double ask;
   string side;
   string role;
   string request_time;
   string local_request_id;
   string client_tag;
};

struct RavaRecoveryResult
{
   RavaRecoveredQuoteSnapshot snapshots[];
   bool timed_close_submitted;
   ulong timed_close_order_id;
   int entry_request_count;
};

// Rebuild the in-memory quote/correlation records only from validated journal
// requests with one exact prior ORDER_BOUND/ORDER_RECOVERED mapping.
bool RavaNativeBuildRuntimeState(const RavaJournalReplayResult &journal,
                                 const RavaNativeRecoveryState &state,
                                 RavaRecoveryResult &result)
{
   ArrayResize(result.snapshots, 0);
   result.timed_close_submitted = state.timed_close_submitted;
   result.timed_close_order_id = state.timed_close_order_id;
   result.entry_request_count = 0;

   if(state.status != RAVA_NATIVE_RECOVERY_OK ||
      state.unresolved_requests != 0 || journal.incomplete_final_record)
      return false;

   for(int i = 0; i < ArraySize(journal.events); i++)
   {
      const RavaJournalEvent prepared = journal.events[i];
      if(prepared.event_type != "REQUEST_PREPARED")
         continue;

      string order_id = "";
      if(!RavaNativeFindOrderEvent(journal, prepared.local_request_id, order_id) ||
         order_id == "")
         return false;

      double bid = StringToDouble(prepared.bid);
      double ask = StringToDouble(prepared.ask);
      if(!MathIsValidNumber(bid) || !MathIsValidNumber(ask) ||
         bid <= 0.0 || ask < bid)
         return false;

      RavaRecoveredQuoteSnapshot item;
      item.order_id = (ulong)StringToInteger(order_id);
      item.bid = bid;
      item.ask = ask;
      item.side = prepared.side;
      item.role = prepared.role;
      item.request_time = prepared.request_time_utc;
      item.local_request_id = prepared.local_request_id;
      item.client_tag = prepared.client_tag;
      if(item.order_id == 0)
         return false;

      int count = ArraySize(result.snapshots);
      if(ArrayResize(result.snapshots, count + 1) != count + 1)
         return false;
      result.snapshots[count] = item;

      if(prepared.role == "entry")
         result.entry_request_count++;
      if(prepared.role == "timed_exit" && result.timed_close_submitted &&
         item.order_id == result.timed_close_order_id)
         result.timed_close_submitted = true;
   }

   if(result.timed_close_submitted && result.timed_close_order_id == 0)
      return false;
   return true;
}

// The EA is not allowed to arm until every stage succeeds. Recovery reads
// broker evidence and appends exact missing journal facts; it never trades.
bool RavaRunNativeStartupRecovery(const long expected_magic, RavaRecoveryResult &result, string &reason)
{
   reason = "";
   ArrayResize(result.snapshots, 0);
   result.timed_close_submitted = false;
   result.timed_close_order_id = 0;
   result.entry_request_count = 0;

   RavaJournalReplayResult initial_replay;
   if(!RavaJournalReplay(initial_replay, reason))
      return false;

   RavaBrokerSnapshot broker_snapshot;
   if(!RavaCollectBrokerHistory(broker_snapshot, reason))
      return false;

   RavaNativeRecoveryState recovery_state;
   if(!RavaReconcileBrokerSnapshot(initial_replay, broker_snapshot,
                                   expected_magic, recovery_state))
   {
      reason = recovery_state.reason;
      return false;
   }

   // Re-read after appends so CSV projection and runtime state see recovered
   // order/deal/finalization events rather than the stale initial replay.
   RavaJournalReplayResult recovered_replay;
   if(!RavaJournalReplay(recovered_replay, reason))
      return false;

   if(!RavaNativeBuildRuntimeState(recovered_replay, recovery_state, result))
   {
      reason = "native recovery could not rebuild complete runtime quote state";
      return false;
   }

   if(!RavaRebuildRecoveredCsvs(recovered_replay, recovery_state, reason))
      return false;

   return true;
}

#endif // RAVA_JOURNAL_STARTUP_MQH
