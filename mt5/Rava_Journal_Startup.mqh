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
