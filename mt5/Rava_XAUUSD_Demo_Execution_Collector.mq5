//+------------------------------------------------------------------+
//| Rava MT5 XAUUSD Demo Execution Collector                         |
//| Disabled by default. Demo-only. No network or credential access. |
//+------------------------------------------------------------------+
#property strict
#property version   "0.1.0"
#property description "Bounded demo-only XAUUSD execution research collector."

#include <Trade/Trade.mqh>
#include "Rava_Journal_Event.mqh"
#include "Rava_Journal_Wire.mqh"
#include "Rava_Journal_Startup.mqh"
#include "Rava_Execution_Lock.mqh"

input bool   EnableDemoExperiments       = false;
input double LotsPerExperiment           = 0.01;
input double MaxLotsPerExperiment        = 0.01;
input int    MaxExperiments              = 5;
input int    HoldSeconds                 = 60;
input int    MinSecondsBetweenExperiments= 300;
input double MaxSpreadPrice              = 0.0;   // Must be configured explicitly.
input double StopLossDistancePrice       = 0.0;   // Server-side emergency stop; must be configured.
input double PipSize                     = 0.0;   // Explicit XAUUSD pip definition; never inferred.
input int    MaxDeviationPoints          = 20;
input ulong  MagicNumber                 = 27122701;
input string AccountTypeLabel            = "unspecified";
input string SessionLabel                = "unspecified";
input string VolatilityRegimeLabel       = "unspecified";

#define RAVA_SYMBOL "XAUUSD"
#define RAVA_COMMENT "RavaExecDemo"
#define RAVA_MAX_EXPERIMENTS_HARD_LIMIT 20

CTrade g_trade;
bool   g_halted = false;
bool   g_timed_close_submitted = false;
ulong  g_timed_close_order_id = 0;
bool   g_journal_has_entry_history = false;
int    g_recovered_entry_request_count = 0;
int    g_experiments_sent = 0;
datetime g_last_entry_time = 0; // Canonical UTC epoch seconds.
string g_last_entry_request_time_utc = "";
int    g_next_side = 0; // 0=buy, 1=sell; alternates after each accepted entry.

struct QuoteSnapshot
{
   ulong order_id;
   double bid;
   double ask;
   string side;
   string role;
   string request_time;
   string local_request_id;
   string client_tag;
   long position_id;
   string parent_local_request_id;
};

QuoteSnapshot g_snapshots[];

string CountKey()
{
   return "RavaExecCount_" + RAVA_SYMBOL + "_" + (string)MagicNumber;
}

string LastEntryKey()
{
   return "RavaExecLastEntryUtc_" + RAVA_SYMBOL + "_" + (string)MagicNumber;
}

int ServerUtcOffsetSeconds()
{
   long offset_seconds = (long)TimeTradeServer() - (long)TimeGMT();
   if(TimeTradeServer() <= 0 || TimeGMT() <= 0 ||
      offset_seconds < -50400 || offset_seconds > 50400)
      return 2147483647;
   return (int)offset_seconds;
}

string IsoUtcWithOffset(datetime server_time, const int offset_seconds)
{
   datetime utc_time = (datetime)((long)server_time - (long)offset_seconds);
   string value = TimeToString(utc_time, TIME_DATE | TIME_SECONDS);
   StringReplace(value, ".", "-");
   StringReplace(value, " ", "T");
   return value + "Z";
}

string CurrentUtcIso()
{
   datetime utc_time = TimeGMT();
   if(utc_time <= 0)
      return "";
   string value = TimeToString(utc_time, TIME_DATE | TIME_SECONDS);
   StringReplace(value, ".", "-");
   StringReplace(value, " ", "T");
   return value + "Z";
}

string IsoUtcFromServerMilliseconds(const long server_time_msc,
                                    const int offset_seconds)
{
   if(server_time_msc < 0 || offset_seconds < -50400 ||
      offset_seconds > 50400)
      return "";
   long utc_time_msc = server_time_msc - (long)offset_seconds * 1000;
   if(utc_time_msc < 0)
      return "";
   long seconds = utc_time_msc / 1000;
   int milliseconds = (int)(utc_time_msc % 1000);
   string value = IsoUtcWithOffset((datetime)seconds, 0);
   if(value == "")
      return "";
   if(milliseconds == 0)
      return value;
   return StringSubstr(value, 0, 19) + "." +
          StringFormat("%03d", milliseconds) + "Z";
}

// Parse only canonical YYYY-MM-DDTHH:MM:SSZ journal timestamps.
bool ParseIsoUtc(const string value, datetime &utc_time)
{
   utc_time = 0;
   if(StringLen(value) != 20 ||
      StringGetCharacter(value, 4) != 45 ||
      StringGetCharacter(value, 7) != 45 ||
      StringGetCharacter(value, 10) != 84 ||
      StringGetCharacter(value, 13) != 58 ||
      StringGetCharacter(value, 16) != 58 ||
      StringGetCharacter(value, 19) != 90)
      return false;

   for(int i = 0; i < 19; i++)
   {
      if(i == 4 || i == 7 || i == 10 || i == 13 || i == 16)
         continue;
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch < 48 || ch > 57)
         return false;
   }

   string normalized = StringSubstr(value, 0, 4) + "." +
                       StringSubstr(value, 5, 2) + "." +
                       StringSubstr(value, 8, 2) + " " +
                       StringSubstr(value, 11, 8);
   datetime parsed = StringToTime(normalized);
   if(parsed <= 0)
      return false;

   string canonical = TimeToString(parsed, TIME_DATE | TIME_SECONDS);
   StringReplace(canonical, ".", "-");
   StringReplace(canonical, " ", "T");
   if(canonical + "Z" != value)
      return false;

   utc_time = parsed;
   return true;
}

bool IsDemoAccount()
{
   return ((ENUM_ACCOUNT_TRADE_MODE)AccountInfoInteger(ACCOUNT_TRADE_MODE)
           == ACCOUNT_TRADE_MODE_DEMO);
}

bool IsAcceptedRetcode(const uint code)
{
   return (code == TRADE_RETCODE_DONE ||
           code == TRADE_RETCODE_DONE_PARTIAL ||
           code == TRADE_RETCODE_PLACED);
}

bool IsFokCloseSupported()
{
   ENUM_SYMBOL_TRADE_EXECUTION execution =
      (ENUM_SYMBOL_TRADE_EXECUTION)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_EXEMODE);
   if(execution == SYMBOL_TRADE_EXECUTION_REQUEST ||
      execution == SYMBOL_TRADE_EXECUTION_INSTANT)
      return true;

   long filling_modes = SymbolInfoInteger(_Symbol, SYMBOL_FILLING_MODE);
   return ((filling_modes & SYMBOL_FILLING_FOK) == SYMBOL_FILLING_FOK);
}

bool ValidateConfiguration()
{
   if(!IsDemoAccount())
   {
      Print("Rava collector halted: account is not DEMO.");
      return false;
   }
   // Netting accounts aggregate all same-symbol trades into one position.
   // That makes independent ownership/volume attribution unsafe: a manual or
   // external trade could be included in the collector's timed close.
   ENUM_ACCOUNT_MARGIN_MODE margin_mode =
      (ENUM_ACCOUNT_MARGIN_MODE)AccountInfoInteger(ACCOUNT_MARGIN_MODE);
   if(margin_mode != ACCOUNT_MARGIN_MODE_RETAIL_HEDGING)
   {
      Print("Rava collector halted: only isolated retail-hedging accounts are supported; netting/exchange modes are not safe for position ownership.");
      return false;
   }
   if(_Symbol != RAVA_SYMBOL)
   {
      Print("Rava collector halted: attach only to exact symbol XAUUSD.");
      return false;
   }
   if(!TerminalInfoInteger(TERMINAL_TRADE_ALLOWED) ||
      !MQLInfoInteger(MQL_TRADE_ALLOWED))
   {
      Print("Rava collector halted: terminal or EA trading permission is off.");
      return false;
   }
   if(MagicNumber == 0 || MaxExperiments < 1 ||
      MaxExperiments > RAVA_MAX_EXPERIMENTS_HARD_LIMIT)
   {
      Print("Rava collector halted: invalid magic number or experiment cap.");
      return false;
   }
   if(HoldSeconds < 1 || HoldSeconds > 3600 ||
      MinSecondsBetweenExperiments < HoldSeconds)
   {
      Print("Rava collector halted: invalid hold/cooldown configuration.");
      return false;
   }
   if(!MathIsValidNumber(LotsPerExperiment) ||
      !MathIsValidNumber(MaxLotsPerExperiment) ||
      !MathIsValidNumber(MaxSpreadPrice) ||
      !MathIsValidNumber(StopLossDistancePrice) ||
      !MathIsValidNumber(PipSize))
   {
      Print("Rava collector halted: non-finite numeric input.");
      return false;
   }
   if(LotsPerExperiment <= 0.0 || MaxLotsPerExperiment <= 0.0 ||
      LotsPerExperiment > MaxLotsPerExperiment)
   {
      Print("Rava collector halted: invalid lot size or lot cap.");
      return false;
   }
   if(MaxSpreadPrice <= 0.0 || StopLossDistancePrice <= 0.0 || PipSize <= 0.0)
   {
      Print("Rava collector halted: MaxSpreadPrice, StopLossDistancePrice and PipSize must be explicitly configured above zero.");
      return false;
   }
   if(MaxDeviationPoints < 0 || MaxDeviationPoints > 100)
   {
      Print("Rava collector halted: deviation must be between 0 and 100 points.");
      return false;
   }

   double volume_min = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MIN);
   double volume_max = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MAX);
   double volume_step = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP);
   if(volume_step <= 0.0 || LotsPerExperiment < volume_min ||
      LotsPerExperiment > volume_max || LotsPerExperiment > MaxLotsPerExperiment)
   {
      Print("Rava collector halted: configured volume is outside broker limits.");
      return false;
   }
   double step_units = LotsPerExperiment / volume_step;
   if(MathAbs(step_units - MathRound(step_units)) > 0.0000001)
   {
      Print("Rava collector halted: lot size is not aligned to broker volume step.");
      return false;
   }

   long stops_level = SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL);
   double point = SymbolInfoDouble(_Symbol, SYMBOL_POINT);
   if(point <= 0.0 || StopLossDistancePrice < (double)stops_level * point)
   {
      Print("Rava collector halted: emergency stop distance violates broker stop level.");
      return false;
   }

   string account_type_label = AccountTypeLabel;
   StringToLower(account_type_label);
   if(AccountTypeLabel == "" || account_type_label == "unspecified" ||
      SessionLabel == "" || VolatilityRegimeLabel == "")
   {
      Print("Rava collector halted: account type must be explicitly identified and metadata labels must be non-empty.");
      return false;
   }
   return true;
}

bool LoadPersistentCount()
{
   string key = CountKey();
   if(!GlobalVariableCheck(key))
   {
      // Never recreate lost counters when the journal proves prior entries.
      if(g_journal_has_entry_history || GlobalVariableSet(key, 0.0) == 0)
         return false;
   }
   double stored = GlobalVariableGet(key);
   if(stored < 0.0 || stored > (double)RAVA_MAX_EXPERIMENTS_HARD_LIMIT ||
      MathFloor(stored) != stored)
      return false;
   g_experiments_sent = (int)stored;
   if(g_experiments_sent != g_recovered_entry_request_count)
      return false;

   if(!GlobalVariableCheck(LastEntryKey()))
   {
      if(g_journal_has_entry_history || GlobalVariableSet(LastEntryKey(), 0.0) == 0)
         return false;
   }
   double last_entry = GlobalVariableGet(LastEntryKey());
   if(last_entry < 0.0 || last_entry > (double)TimeGMT())
      return false;

   if(g_recovered_entry_request_count == 0)
   {
      if(g_last_entry_request_time_utc != "" || last_entry != 0.0)
         return false;
      g_last_entry_time = 0;
   }
   else
   {
      datetime journal_last_entry_utc = 0;
      if(g_last_entry_request_time_utc == "" ||
         !ParseIsoUtc(g_last_entry_request_time_utc, journal_last_entry_utc) ||
         last_entry != (double)journal_last_entry_utc)
         return false;
      g_last_entry_time = journal_last_entry_utc;
   }

   g_next_side = (g_experiments_sent % 2);
   return true;
}

bool PersistCount()
{
   // Persist the cooldown timestamp first. If the second write fails, the
   // older count remains below the journal-recovered count and startup halts.
   // Writing count first could leave a new count paired with a stale cooldown.
   if(GlobalVariableSet(LastEntryKey(), (double)g_last_entry_time) == 0 ||
      GlobalVariableSet(CountKey(), (double)g_experiments_sent) == 0)
      return false;
   GlobalVariablesFlush();
   return true;
}

string RequestSequenceKey()
{
   return "RavaExecRequestSeq_" + RAVA_SYMBOL + "_" + (string)MagicNumber;
}

bool CreateRequestIdentity(string &local_request_id, string &client_tag)
{
   // A terminal-persisted monotonic sequence prevents correlation IDs from
   // repeating when the EA or terminal restarts. No account identifier is stored.
   string key = RequestSequenceKey();
   if(!GlobalVariableCheck(key) && GlobalVariableSet(key, 0.0) == 0 &&
      !GlobalVariableCheck(key))
      return false;

   for(int attempt = 0; attempt < 20; attempt++)
   {
      double previous = GlobalVariableGet(key);
      if(previous < 0.0 || previous >= 9007199254740990.0 ||
         MathFloor(previous) != previous)
         return false;
      double next_value = previous + 1.0;
      if(!GlobalVariableSetOnCondition(key, next_value, previous))
         continue;
      GlobalVariablesFlush();

      local_request_id = "R" + (string)((long)TimeGMT()) +
                         "-" + (string)((long)next_value);
      client_tag = "RV" + local_request_id;
      if(StringLen(client_tag) > 31)
         return false;
      return true;
   }
   return false;
}

bool AppendJournalEvent(RavaJournalEvent &event)
{
   if(event.schema_version == 0)
      event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   string event_json;
   if(!RavaJournalBuildCanonicalEvent(event, event_json))
   {
      Print("Rava journal rejected invalid event contract: ", event.event_type);
      return false;
   }

   if(FileIsExist(RAVA_JOURNAL_FILE))
   {
      RavaJournalReplayResult existing;
      string replay_reason = "";
      if(!RavaJournalReplay(existing, replay_reason) ||
         existing.incomplete_final_record)
      {
         Print("Rava journal append refused: existing journal is unreadable or has an incomplete tail: ",
               replay_reason);
         return false;
      }
      for(int i = 0; i < ArraySize(existing.events); i++)
      {
         if(existing.events[i].event_id != event.event_id)
            continue;
         if(!RavaJournalEventsEqual(existing.events[i], event))
         {
            Print("Rava journal rejected conflicting retry for event_id: ",
                  event.event_id);
            return false;
         }
         return true; // Exact retry is idempotent; do not append duplicate bytes.
      }
   }

   if(!RavaJournalAppendCanonicalEvent(event_json))
   {
      Print("Rava journal append failed: ", event.event_type,
            "; error=", GetLastError());
      return false;
   }
   return true;
}

bool AppendPreparedRequest(const string local_request_id,
                           const string client_tag,
                           const string side, const string role,
                           const double bid, const double ask,
                           const double volume, const string request_time,
                           const int server_utc_offset_seconds,
                           const long position_id = 0,
                           const string parent_local_request_id = "")
{
   RavaJournalEvent event;
   event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   event.account_mode = "demo";
   event.account_type = AccountTypeLabel;
   event.ask = DoubleToString(ask, _Digits);
   event.bid = DoubleToString(bid, _Digits);
   event.broker = AccountInfoString(ACCOUNT_COMPANY);
   event.client_tag = client_tag;
   event.deal_id = "";
   event.deal_reason = "";
   event.deal_reason_code = "";
   event.deal_server_utc_offset_seconds = "";
   event.deal_time_msc = "";
   event.deal_time_utc = "";
   event.deal_time_utc_status = "";
   event.event_id = local_request_id + "-PREP";
   event.event_time_utc = request_time;
   event.event_type = "REQUEST_PREPARED";
   event.exit_local_request_id = "";
   event.fill_price = "";
   event.fill_volume_lots = "";
   event.local_request_id = local_request_id;
   event.order_id = "";
   event.parent_local_request_id = parent_local_request_id;
   event.pip_size = DoubleToString(PipSize, 8);
   event.position_id = (position_id > 0 ? (string)position_id : "");
   event.request_time_utc = request_time;
   event.requested_volume_lots = DoubleToString(volume, 8);
   event.role = role;
   event.server_utc_offset_seconds = IntegerToString(server_utc_offset_seconds);
   event.session = SessionLabel;
   event.side = side;
   event.state = "";
   event.symbol = RAVA_SYMBOL;
   event.volatility_regime = VolatilityRegimeLabel;
   return AppendJournalEvent(event);
}

bool AppendOrderBound(const string local_request_id,
                      const string client_tag, const ulong order_id,
                      const string event_time)
{
   RavaJournalEvent event;
   event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   event.account_mode = "";
   event.account_type = "";
   event.ask = "";
   event.bid = "";
   event.broker = "";
   event.client_tag = client_tag;
   event.deal_id = "";
   event.deal_reason = "";
   event.deal_reason_code = "";
   event.deal_server_utc_offset_seconds = "";
   event.deal_time_msc = "";
   event.deal_time_utc = "";
   event.deal_time_utc_status = "";
   event.event_id = local_request_id + "-BOUND-" + (string)order_id;
   event.event_time_utc = event_time;
   event.event_type = "ORDER_BOUND";
   event.exit_local_request_id = "";
   event.fill_price = "";
   event.fill_volume_lots = "";
   event.local_request_id = local_request_id;
   event.order_id = (string)order_id;
   event.parent_local_request_id = "";
   event.pip_size = "";
   event.position_id = "";
   event.request_time_utc = "";
   event.requested_volume_lots = "";
   event.role = "";
   event.server_utc_offset_seconds = "";
   event.session = "";
   event.side = "";
   event.state = "";
   event.symbol = "";
   event.volatility_regime = "";
   return AppendJournalEvent(event);
}

bool AppendDealRecorded(const QuoteSnapshot &snapshot,
                        const ulong deal_id, const long position_id,
                        const double fill_price,
                        const double fill_volume, const long deal_time_msc,
                        const string deal_time_utc,
                        const int deal_server_utc_offset_seconds,
                        const string event_time)
{
   RavaJournalEvent event;
   event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   event.account_mode = "";
   event.account_type = "";
   event.ask = "";
   event.bid = "";
   event.broker = "";
   event.client_tag = snapshot.client_tag;
   event.deal_id = (string)deal_id;
   event.deal_reason = "";
   event.deal_reason_code = "";
   event.deal_server_utc_offset_seconds =
      IntegerToString(deal_server_utc_offset_seconds);
   event.deal_time_msc = (string)deal_time_msc;
   event.deal_time_utc = deal_time_utc;
   event.deal_time_utc_status = "observed";
   event.event_id = snapshot.local_request_id + "-DEAL-" + (string)deal_id;
   event.event_time_utc = event_time;
   event.event_type = "DEAL_RECORDED";
   event.exit_local_request_id = "";
   event.fill_price = DoubleToString(fill_price, _Digits);
   event.fill_volume_lots = DoubleToString(fill_volume, 8);
   event.local_request_id = snapshot.local_request_id;
   event.order_id = (string)snapshot.order_id;
   event.parent_local_request_id = "";
   event.pip_size = "";
   event.position_id = (string)position_id;
   event.request_time_utc = "";
   event.requested_volume_lots = "";
   event.role = "";
   event.server_utc_offset_seconds = "";
   event.session = "";
   event.side = "";
   event.state = "";
   event.symbol = "";
   event.volatility_regime = "";
   return AppendJournalEvent(event);
}

bool AppendPositionExitRecorded(
   const QuoteSnapshot &entry_snapshot,
   const string exit_local_request_id,
   const ulong exit_order_id,
   const ulong deal_id,
   const long position_id,
   const long deal_reason_code,
   const string deal_reason,
   const string exit_side,
   const double fill_price,
   const double fill_volume,
   const long deal_time_msc,
   const string deal_time_utc,
   const int deal_server_utc_offset_seconds,
   const string event_time,
   RavaJournalEvent &event)
{
   if(exit_order_id == 0 || deal_id == 0 || position_id <= 0 ||
      deal_reason_code < 0 || entry_snapshot.role != "entry" ||
      entry_snapshot.position_id != position_id ||
      (exit_side != "buy" && exit_side != "sell"))
      return false;

   ZeroMemory(event);
   event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   event.account_mode = "";
   event.account_type = "";
   event.ask = "";
   event.bid = "";
   event.broker = "";
   event.client_tag = "";
   event.deal_id = (string)deal_id;
   event.deal_reason = deal_reason;
   event.deal_reason_code = (string)deal_reason_code;
   event.deal_server_utc_offset_seconds =
      IntegerToString(deal_server_utc_offset_seconds);
   event.deal_time_msc = (string)deal_time_msc;
   event.deal_time_utc = deal_time_utc;
   event.deal_time_utc_status = "observed";
   event.event_id = entry_snapshot.local_request_id + "-EXIT-" + (string)deal_id;
   event.event_time_utc = event_time;
   event.event_type = "POSITION_EXIT_RECORDED";
   event.exit_local_request_id = exit_local_request_id;
   event.fill_price = DoubleToString(fill_price, _Digits);
   event.fill_volume_lots = DoubleToString(fill_volume, 8);
   event.local_request_id = entry_snapshot.local_request_id;
   event.order_id = (string)exit_order_id;
   event.parent_local_request_id = "";
   event.pip_size = "";
   event.position_id = (string)position_id;
   event.request_time_utc = "";
   event.requested_volume_lots = "";
   event.role = "";
   event.server_utc_offset_seconds = "";
   event.session = "";
   event.side = exit_side;
   event.state = "";
   event.symbol = "";
   event.volatility_regime = "";
   return AppendJournalEvent(event);
}

bool HasPriorJournalRecords()
{
   if(!FileIsExist(RAVA_JOURNAL_FILE))
      return false;
   int handle = FileOpen(RAVA_JOURNAL_FILE, FILE_READ | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
      return true; // Cannot inspect the journal: fail closed.
   ulong size = FileSize(handle);
   FileClose(handle);
   return (size > 0);
}

int FindSnapshot(const ulong order_id)
{
   for(int i = 0; i < ArraySize(g_snapshots); i++)
      if(g_snapshots[i].order_id == order_id)
         return i;
   return -1;
}

bool FindEntrySnapshotByPositionId(const long position_id, int &snapshot_index)
{
   snapshot_index = -1;
   if(position_id <= 0)
      return false;
   for(int i = 0; i < ArraySize(g_snapshots); i++)
   {
      if(g_snapshots[i].role != "entry" ||
         g_snapshots[i].position_id != position_id)
         continue;
      if(snapshot_index >= 0 &&
         g_snapshots[snapshot_index].local_request_id !=
            g_snapshots[i].local_request_id)
         return false;
      snapshot_index = i;
   }
   return (snapshot_index >= 0);
}

bool AddSnapshot(const ulong order_id, const double bid, const double ask,
                 const string side, const string role, const string request_time,
                 const string local_request_id, const string client_tag,
                 const long position_id = 0,
                 const string parent_local_request_id = "")
{
   if(order_id == 0 || ask < bid || bid <= 0.0 || ask <= 0.0)
      return false;
   int index = FindSnapshot(order_id);
   if(index >= 0)
      return false;

   int size = ArraySize(g_snapshots);
   if(ArrayResize(g_snapshots, size + 1) != size + 1)
      return false;
   g_snapshots[size].order_id = order_id;
   g_snapshots[size].bid = bid;
   g_snapshots[size].ask = ask;
   g_snapshots[size].side = side;
   g_snapshots[size].role = role;
   g_snapshots[size].request_time = request_time;
   g_snapshots[size].local_request_id = local_request_id;
   g_snapshots[size].client_tag = client_tag;
   g_snapshots[size].position_id = position_id;
   g_snapshots[size].parent_local_request_id = parent_local_request_id;
   return true;
}

int OpenCsv(const string filename)
{
   int handle = FileOpen(filename,
                         FILE_READ | FILE_WRITE | FILE_CSV | FILE_ANSI | FILE_SHARE_READ,
                         ',');
   if(handle == INVALID_HANDLE)
   {
      Print("Rava collector could not open ", filename, "; error=", GetLastError());
      return INVALID_HANDLE;
   }
   FileSeek(handle, 0, SEEK_END);
   return handle;
}

bool AppendRequest(const ulong order_id, const string side, const string role,
                   const double bid, const double ask, const double volume,
                   const string request_time)
{
   int handle = OpenCsv("Rava_XAUUSD_requests.csv");
   if(handle == INVALID_HANDLE)
      return false;
   ulong initial_size = FileSize(handle);
   ResetLastError();
   uint header_written = 1;
   if(initial_size == 0)
      header_written = FileWrite(handle, "request_time_utc", "broker", "account_type", "account_mode",
                                 "symbol", "side", "role", "bid", "ask", "volume_lots",
                                 "pip_size", "order_id", "session", "volatility_regime");
   uint row_written = FileWrite(handle, request_time, AccountInfoString(ACCOUNT_COMPANY),
                                AccountTypeLabel, "demo", RAVA_SYMBOL, side, role, bid, ask,
                                volume, PipSize, order_id, SessionLabel, VolatilityRegimeLabel);
   int write_error = GetLastError();
   ResetLastError();
   FileFlush(handle);
   int flush_error = GetLastError();
   ulong final_size = FileSize(handle);
   FileClose(handle);
   if(header_written == 0 || row_written == 0 || write_error != 0 ||
      flush_error != 0 || final_size <= initial_size)
   {
      Print("Rava collector could not persist request CSV row; journal remains authoritative.");
      return false;
   }
   return true;
}

bool AppendFill(const ulong deal_id, const ulong order_id, const string side,
                const double bid, const double ask, const double fill_price,
                const double volume, const long deal_time_msc,
                const string event_time, const string deal_time_utc,
                const int deal_server_utc_offset_seconds,
                const string deal_time_utc_status,
                const string role, const string request_time)
{
   int handle = OpenCsv("Rava_XAUUSD_fills.csv");
   if(handle == INVALID_HANDLE)
      return false;
   ulong initial_size = FileSize(handle);
   ResetLastError();
   uint header_written = 1;
   if(initial_size == 0)
      header_written = FileWrite(handle, "timestamp", "broker", "account_type", "account_mode",
                                 "symbol", "session", "side", "execution_type", "bid", "ask",
                                 "reference_price", "fill_price", "spread_price", "volume_lots",
                                 "pip_size", "volatility_regime", "deal_id", "order_id",
                                 "order_role", "request_time_utc", "deal_time_msc",
                                 "deal_time_utc", "deal_server_utc_offset_seconds",
                                 "deal_time_utc_status");
   double reference_price = (side == "buy" ? ask : bid);
   uint row_written = FileWrite(handle, event_time, AccountInfoString(ACCOUNT_COMPANY),
                                AccountTypeLabel, "demo", RAVA_SYMBOL, SessionLabel, side, "market",
                                bid, ask, reference_price, fill_price, ask - bid, volume, PipSize,
                                VolatilityRegimeLabel, deal_id, order_id, role, request_time,
                                deal_time_msc, deal_time_utc,
                                IntegerToString(deal_server_utc_offset_seconds),
                                deal_time_utc_status);
   int write_error = GetLastError();
   ResetLastError();
   FileFlush(handle);
   int flush_error = GetLastError();
   ulong final_size = FileSize(handle);
   FileClose(handle);
   if(header_written == 0 || row_written == 0 || write_error != 0 ||
      flush_error != 0 || final_size <= initial_size)
   {
      Print("Rava collector could not persist fill CSV row; journal remains authoritative.");
      return false;
   }
   return true;
}

bool HasAnyPositionOnSymbol(bool &has_position)
{
   has_position = false;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0)
      {
         g_halted = true;
         Print("Rava collector halted: could not enumerate an open position; new entry blocked.");
         return false;
      }

      string symbol = "";
      if(!PositionGetString(POSITION_SYMBOL, symbol) || symbol == "")
      {
         g_halted = true;
         Print("Rava collector halted: could not read an open position symbol; new entry blocked.");
         return false;
      }
      if(symbol == RAVA_SYMBOL)
         has_position = true;
   }
   return true;
}

bool CountOurPositions(int &count)
{
   count = 0;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0)
      {
         g_halted = true;
         Print("Rava collector halted: could not enumerate a position while counting owned exposure.");
         return false;
      }

      string symbol = "";
      long magic = 0;
      if(!PositionGetString(POSITION_SYMBOL, symbol) || symbol == "" ||
         !PositionGetInteger(POSITION_MAGIC, magic))
      {
         g_halted = true;
         Print("Rava collector halted: could not read position identity while counting owned exposure.");
         return false;
      }
      if(symbol == RAVA_SYMBOL && (ulong)magic == MagicNumber)
      {
         long position_identifier = 0;
         int entry_snapshot_index = -1;
         if(!PositionGetInteger(POSITION_IDENTIFIER, position_identifier) ||
            position_identifier <= 0 ||
            !FindEntrySnapshotByPositionId(position_identifier, entry_snapshot_index))
         {
            g_halted = true;
            Print("Rava collector halted: owned open position has no exact journaled POSITION_IDENTIFIER lineage.");
            return false;
         }
         count++;
      }
   }
   return true;
}

bool SubmitTimedClose(const ulong ticket)
{
   if(!PositionSelectByTicket(ticket))
   {
      g_halted = true;
      Print("Rava collector halted: could not select the exact owned position ticket for timed close.");
      return false;
   }
   if(!IsFokCloseSupported())
   {
      g_halted = true;
      Print("Rava timed exit halted: symbol does not support FOK; no close request sent.");
      return false;
   }

   long position_type_value = -1;
   long position_identifier = 0;
   double position_volume = 0.0;
   if(!PositionGetInteger(POSITION_TYPE, position_type_value) ||
      !PositionGetInteger(POSITION_IDENTIFIER, position_identifier) ||
      !PositionGetDouble(POSITION_VOLUME, position_volume) ||
      (position_type_value != POSITION_TYPE_BUY &&
       position_type_value != POSITION_TYPE_SELL) ||
      position_identifier <= 0 ||
      !MathIsValidNumber(position_volume) || position_volume <= 0.0)
   {
      g_halted = true;
      Print("Rava collector halted: could not read a valid position type and volume for timed close.");
      return false;
   }
   ENUM_POSITION_TYPE position_type =
      (ENUM_POSITION_TYPE)position_type_value;
   string side = (position_type == POSITION_TYPE_BUY ? "sell" : "buy");
   int parent_snapshot_index = -1;
   if(!FindEntrySnapshotByPositionId(position_identifier, parent_snapshot_index))
   {
      g_halted = true;
      Print("Rava collector halted: timed exit position identifier has no unique parent entry lineage.");
      return false;
   }
   string parent_local_request_id =
      g_snapshots[parent_snapshot_index].local_request_id;

   MqlTick tick;
   if(!SymbolInfoTick(_Symbol, tick) || tick.bid <= 0.0 ||
      tick.ask <= 0.0 || tick.ask < tick.bid)
      return false;
   // The spread cap gates new entries only. Timed exits prioritize reducing exposure.

   int server_utc_offset_seconds = ServerUtcOffsetSeconds();
   if(server_utc_offset_seconds == 2147483647)
   {
      g_halted = true;
      Print("Rava collector halted: could not capture a valid server UTC offset for timed exit.");
      return false;
   }
   string request_time = IsoUtcWithOffset(TimeTradeServer(),
                                          server_utc_offset_seconds);
   datetime request_time_utc = 0;
   if(!ParseIsoUtc(request_time, request_time_utc))
   {
      g_halted = true;
      Print("Rava collector halted: generated timed-exit request UTC timestamp is invalid.");
      return false;
   }
   string local_request_id, client_tag;
   if(!CreateRequestIdentity(local_request_id, client_tag))
   {
      g_halted = true;
      Print("Rava collector halted: could not allocate a unique persistent request ID.");
      return false;
   }

   MqlTradeRequest request;
   MqlTradeResult result;
   ZeroMemory(request);
   ZeroMemory(result);
   request.action = TRADE_ACTION_DEAL;
   request.position = ticket;
   request.symbol = _Symbol;
   request.volume = position_volume;
   request.type = (position_type == POSITION_TYPE_BUY ? ORDER_TYPE_SELL : ORDER_TYPE_BUY);
   request.price = (side == "sell" ? tick.bid : tick.ask);
   request.deviation = (ulong)MaxDeviationPoints;
   request.magic = MagicNumber;
   request.comment = client_tag;
   request.type_filling = ORDER_FILLING_FOK;

   // Journal intent before asking the broker to close the position.
   if(!AppendPreparedRequest(local_request_id, client_tag, side, "timed_exit",
                             tick.bid, tick.ask, position_volume, request_time,
                             server_utc_offset_seconds, position_identifier,
                             parent_local_request_id))
   {
      g_halted = true;
      Print("Rava collector halted: timed-exit intent was not journaled; close was not sent.");
      return false;
   }

   // Never issue a second close while this request may still be executing.
   g_timed_close_submitted = true;
   bool sent = OrderSend(request, result);
   if(!sent || !IsAcceptedRetcode(result.retcode))
   {
      g_halted = true; // Prepared intent remains unresolved; do not issue another request.
      Print("Rava timed exit failed; prepared journal intent remains unresolved; retcode=",
            result.retcode, "; terminal_error=", GetLastError());
      return false;
   }

   ulong order_id = result.order;
   if(order_id == 0 ||
      !AppendOrderBound(local_request_id, client_tag, order_id, CurrentUtcIso()) ||
      !AddSnapshot(order_id, tick.bid, tick.ask, side, "timed_exit",
                   request_time, local_request_id, client_tag,
                   position_identifier, parent_local_request_id))
   {
      g_halted = true;
      Print("Rava collector halted: accepted timed exit could not be journaled/correlated.");
      return false;
   }
   g_timed_close_order_id = order_id;
   if(!AppendRequest(order_id, side, "timed_exit", tick.bid, tick.ask,
                     position_volume, request_time))
   {
      g_halted = true;
      Print("Rava collector halted: accepted timed-exit request could not be exported; journal remains authoritative.");
      return false;
   }
   if(result.retcode == TRADE_RETCODE_DONE_PARTIAL ||
      result.retcode == TRADE_RETCODE_PLACED)
   {
      g_halted = true;
      Print("Rava timed exit requires reconciliation: non-final FOK response retcode=",
            result.retcode);
   }
   return true;
}

bool RefreshTimedCloseState()
{
   if(!g_timed_close_submitted)
      return true;
   if(g_timed_close_order_id == 0)
   {
      g_halted = true;
      Print("Rava collector halted: pending timed exit has no broker order ID.");
      return false;
   }
   if(OrderSelect(g_timed_close_order_id))
      return false; // Active order: preserve the duplicate-close guard.
   if(!HistoryOrderSelect(g_timed_close_order_id))
      return false; // Missing broker evidence must preserve the duplicate-close guard.

   long close_state = HistoryOrderGetInteger(g_timed_close_order_id, ORDER_STATE);
   if(close_state == ORDER_STATE_FILLED)
   {
      // A fully filled close should leave no collector-owned position. If one
      // remains, do not automatically submit another close after restart.
      int remaining_positions = 0;
      if(!CountOurPositions(remaining_positions))
         return false;
      if(remaining_positions > 0)
      {
         g_halted = true;
         Print("Rava collector halted: timed-exit order is FILLED but an owned position remains.");
         return false;
      }
      g_timed_close_submitted = false;
      g_timed_close_order_id = 0;
      return true;
   }

   if(close_state == ORDER_STATE_CANCELED ||
      close_state == ORDER_STATE_REJECTED ||
      close_state == ORDER_STATE_EXPIRED)
   {
      // A terminal unsuccessful close is not permission for an automatic
      // retry. Keep the pending guard and halt for operator reconciliation.
      g_halted = true;
      Print("Rava collector halted: timed-exit order ended without FILLED state=", close_state);
      return false;
   }

   // Unknown or non-terminal history states remain guarded.
   return false;
}

void ManageOurPosition()
{
   if(!RefreshTimedCloseState() || g_halted)
      return;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0)
      {
         g_halted = true;
         Print("Rava collector halted: could not enumerate a position for timed-exit management.");
         return;
      }

      string symbol = "";
      long magic = 0;
      long opened_value = 0;
      long position_identifier = 0;
      if(!PositionGetString(POSITION_SYMBOL, symbol) || symbol == "" ||
         !PositionGetInteger(POSITION_MAGIC, magic) ||
         !PositionGetInteger(POSITION_TIME, opened_value))
      {
         g_halted = true;
         Print("Rava collector halted: could not read position properties for timed-exit management.");
         return;
      }
      if(symbol != RAVA_SYMBOL || (ulong)magic != MagicNumber)
         continue;

      int entry_snapshot_index = -1;
      if(!PositionGetInteger(POSITION_IDENTIFIER, position_identifier) ||
         position_identifier <= 0 ||
         !FindEntrySnapshotByPositionId(position_identifier, entry_snapshot_index))
      {
         g_halted = true;
         Print("Rava collector halted: live owned position has no exact journaled POSITION_IDENTIFIER lineage.");
         return;
      }

      datetime opened = (datetime)opened_value;
      if((TimeCurrent() - opened) >= HoldSeconds && !g_timed_close_submitted)
         SubmitTimedClose(ticket);
      return;
   }
}

void TrySubmitExperiment()
{
   if(g_halted || !EnableDemoExperiments)
      return;
   if(!IsDemoAccount() || _Symbol != RAVA_SYMBOL)
   {
      g_halted = true;
      Print("Rava collector halted: demo-account or exact-symbol guard failed.");
      return;
   }
   if(g_experiments_sent >= MaxExperiments)
      return;
   bool has_position = false;
   if(!HasAnyPositionOnSymbol(has_position))
      return;
   if(has_position)
      return;
   if(g_last_entry_time > 0 &&
      (TimeGMT() - g_last_entry_time) < MinSecondsBetweenExperiments)
      return;

   MqlTick tick;
   if(!SymbolInfoTick(_Symbol, tick) || tick.bid <= 0.0 ||
      tick.ask < tick.bid || (tick.ask - tick.bid) > MaxSpreadPrice)
      return;

   string side = (g_next_side == 0 ? "buy" : "sell");
   double entry_price = (side == "buy" ? tick.ask : tick.bid);
   double stop_loss = (side == "buy"
                       ? entry_price - StopLossDistancePrice
                       : entry_price + StopLossDistancePrice);
   int digits = (int)SymbolInfoInteger(_Symbol, SYMBOL_DIGITS);
   stop_loss = NormalizeDouble(stop_loss, digits);
   long stops_level = SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL);
   double minimum_stop_distance =
      (double)stops_level * SymbolInfoDouble(_Symbol, SYMBOL_POINT);
   if(stop_loss <= 0.0 ||
      (side == "buy" && (tick.bid - stop_loss) < minimum_stop_distance) ||
      (side == "sell" && (stop_loss - tick.ask) < minimum_stop_distance))
   {
      Print("Rava experiment skipped: emergency stop is invalid for the current executable quote.");
      return;
   }
   int server_utc_offset_seconds = ServerUtcOffsetSeconds();
   if(server_utc_offset_seconds == 2147483647)
   {
      g_halted = true;
      Print("Rava collector halted: could not capture a valid server UTC offset for entry.");
      return;
   }
   string request_time = IsoUtcWithOffset(TimeTradeServer(),
                                          server_utc_offset_seconds);
   datetime request_time_utc = 0;
   if(!ParseIsoUtc(request_time, request_time_utc))
   {
      g_halted = true;
      Print("Rava collector halted: generated entry request UTC timestamp is invalid.");
      return;
   }
   string local_request_id, client_tag;
   if(!CreateRequestIdentity(local_request_id, client_tag))
   {
      g_halted = true;
      Print("Rava collector halted: could not allocate a unique persistent request ID.");
      return;
   }

   // Write-ahead intent: no broker request may be sent if this append fails.
   if(!AppendPreparedRequest(local_request_id, client_tag, side, "entry",
                             tick.bid, tick.ask, LotsPerExperiment, request_time,
                             server_utc_offset_seconds))
   {
      g_halted = true;
      Print("Rava collector halted: entry intent was not journaled; order was not sent.");
      return;
   }

   g_trade.SetExpertMagicNumber(MagicNumber);
   g_trade.SetDeviationInPoints((ulong)MaxDeviationPoints);
   g_trade.SetTypeFillingBySymbol(_Symbol);

   bool sent = false;
   if(side == "buy")
      sent = g_trade.Buy(LotsPerExperiment, _Symbol, 0.0, stop_loss, 0.0, client_tag);
   else
      sent = g_trade.Sell(LotsPerExperiment, _Symbol, 0.0, stop_loss, 0.0, client_tag);

   uint retcode = g_trade.ResultRetcode();
   if(!sent || !IsAcceptedRetcode(retcode))
   {
      g_halted = true; // Prepared intent remains unresolved; do not issue another request.
      Print("Rava demo experiment request rejected; prepared journal intent remains unresolved; retcode=", retcode,
            " ", g_trade.ResultRetcodeDescription());
      return;
   }

   ulong order_id = g_trade.ResultOrder();
   if(order_id == 0 ||
      !AppendOrderBound(local_request_id, client_tag, order_id, CurrentUtcIso()) ||
      !AddSnapshot(order_id, tick.bid, tick.ask, side, "entry",
                   request_time, local_request_id, client_tag))
   {
      g_halted = true;
      Print("Rava collector halted: accepted order could not be journaled/correlated.");
      return;
   }

   g_experiments_sent++;
   g_last_entry_time = request_time_utc;
   g_next_side = 1 - g_next_side;
   if(!PersistCount())
   {
      g_halted = true;
      Print("Rava collector halted: could not persist experiment count/cooldown.");
      return;
   }
   if(!AppendRequest(order_id, side, "entry", tick.bid, tick.ask,
                     LotsPerExperiment, request_time))
   {
      g_halted = true;
      Print("Rava collector halted: accepted entry request could not be exported; journal remains authoritative.");
      return;
   }
}

int OnInit()
{
   if(!EnableDemoExperiments)
   {
      Print("Rava collector loaded safely: EnableDemoExperiments=false; no orders will be sent.");
      return INIT_SUCCEEDED;
   }
   if(!ValidateConfiguration())
      return INIT_FAILED;

   // A host-wide exclusive handle prevents two collector instances from
   // racing through recovery and submitting simultaneous experiments.
   if(!RavaExecutionLockAcquire())
   {
      Print("Rava collector halted: another collector instance owns the host lock.");
      return INIT_FAILED;
   }

   RavaRecoveryResult recovery;
   string recovery_reason = "";
   if(!RavaRunNativeStartupRecovery((long)MagicNumber, recovery, recovery_reason))
   {
      Print("Rava collector halted: native startup recovery failed: ", recovery_reason);
      RavaExecutionLockRelease();
      return INIT_FAILED;
   }

   ArrayResize(g_snapshots, 0);
   for(int i = 0; i < ArraySize(recovery.snapshots); i++)
   {
      const RavaRecoveredQuoteSnapshot restored = recovery.snapshots[i];
      if(!AddSnapshot(restored.order_id, restored.bid, restored.ask,
                      restored.side, restored.role, restored.request_time,
                      restored.local_request_id, restored.client_tag,
                      restored.position_id, restored.parent_local_request_id))
      {
         Print("Rava collector halted: recovered quote snapshot is invalid or duplicated.");
         RavaExecutionLockRelease();
         return INIT_FAILED;
      }
   }
   int verified_owned_positions = 0;
   if(!CountOurPositions(verified_owned_positions))
   {
      Print("Rava collector halted: open position identifiers could not be reconciled to journal lineage.");
      RavaExecutionLockRelease();
      return INIT_FAILED;
   }

   g_timed_close_submitted = recovery.timed_close_submitted;
   g_timed_close_order_id = recovery.timed_close_order_id;
   g_recovered_entry_request_count = recovery.entry_request_count;
   g_last_entry_request_time_utc = recovery.last_entry_request_time_utc;
   g_journal_has_entry_history = (recovery.entry_request_count > 0);

   if(!LoadPersistentCount())
   {
      Print("Rava collector halted: persistent experiment counter/cooldown is missing or inconsistent with journal history.");
      RavaExecutionLockRelease();
      return INIT_FAILED;
   }

   g_trade.SetExpertMagicNumber(MagicNumber);
   g_trade.SetDeviationInPoints((ulong)MaxDeviationPoints);
   g_trade.SetTypeFillingBySymbol(_Symbol);
   g_trade.SetAsyncMode(false);
   if(!EventSetTimer(1))
   {
      Print("Rava collector halted: timer initialization failed; execution lock released.");
      RavaExecutionLockRelease();
      return INIT_FAILED;
   }
   Print("Rava collector armed on DEMO only. Existing symbol positions block new experiments. Count=",
         g_experiments_sent, "/", MaxExperiments);
   return INIT_SUCCEEDED;
}

void OnDeinit(const int reason)
{
   EventKillTimer();
   if(!RavaExecutionLockRelease())
      Print("Rava collector warning: execution lock release reported failure.");
}

void OnTimer()
{
   if(!EnableDemoExperiments)
      return;
   if(g_rava_execution_lock_handle == INVALID_HANDLE)
   {
      g_halted = true;
      Print("Rava collector halted: exclusive host lock handle is no longer valid.");
      return;
   }
   if(!IsDemoAccount() || _Symbol != RAVA_SYMBOL)
   {
      g_halted = true;
      Print("Rava collector halted: account mode or chart symbol changed.");
      return;
   }

   // Run exit management before evaluating the entry gate; any halted state remains fail-closed.
   ManageOurPosition();
   if(g_halted || g_timed_close_submitted)
      return;
   int owned_positions = 0;
   if(!CountOurPositions(owned_positions))
      return;
   if(owned_positions > 0)
      return;
   TrySubmitExperiment();
}

// Reconcile an exit callback whose parent entry snapshot has not arrived yet.
// MT5 does not guarantee transaction callback ordering. Recover only from exact
// broker order/deal/position lineage; never infer ownership from time or price.
bool RecoverUnmatchedLiveExit(const ulong deal_id, const ulong order_id,
                              const long position_id, const ulong deal_magic)
{
   RavaRecoveryResult recovery;
   string recovery_reason = "";
   if(!RavaRunNativeStartupRecovery((long)MagicNumber, recovery, recovery_reason))
   {
      g_halted = true;
      Print("Rava collector halted: out-of-order exit history recovery failed: ",
            recovery_reason);
      return false;
   }

   // Merge exact recovered snapshots into the live correlation table. Existing
   // order snapshots are updated only when every immutable request field agrees.
   for(int i = 0; i < ArraySize(recovery.snapshots); i++)
   {
      const RavaRecoveredQuoteSnapshot restored = recovery.snapshots[i];
      int existing_index = FindSnapshot(restored.order_id);
      if(existing_index >= 0)
      {
         const QuoteSnapshot existing = g_snapshots[existing_index];
         if(existing.local_request_id != restored.local_request_id ||
            existing.client_tag != restored.client_tag ||
            existing.role != restored.role ||
            existing.side != restored.side ||
            existing.request_time != restored.request_time ||
            existing.parent_local_request_id != restored.parent_local_request_id ||
            MathAbs(existing.bid - restored.bid) > 0.00000001 ||
            MathAbs(existing.ask - restored.ask) > 0.00000001 ||
            (existing.position_id > 0 && restored.position_id > 0 &&
             existing.position_id != restored.position_id))
         {
            g_halted = true;
            Print("Rava collector halted: recovered order snapshot conflicts with live request lineage.");
            return false;
         }
         if(restored.position_id > 0)
            g_snapshots[existing_index].position_id = restored.position_id;
      }
      else if(!AddSnapshot(restored.order_id, restored.bid, restored.ask,
                           restored.side, restored.role, restored.request_time,
                           restored.local_request_id, restored.client_tag,
                           restored.position_id, restored.parent_local_request_id))
      {
         g_halted = true;
         Print("Rava collector halted: recovered order snapshot could not be merged.");
         return false;
      }
   }

   int parent_index = -1;
   if(!FindEntrySnapshotByPositionId(position_id, parent_index))
   {
      // An unrelated XAUUSD exit is not ours. A deal carrying our magic without
      // exact parent lineage is a hard conflict, not a reason to guess.
      if(deal_magic == MagicNumber)
      {
         g_halted = true;
         Print("Rava collector halted: recovered owned exit has no unique parent position lineage; deal=",
               deal_id, "; order=", order_id, "; position_id=", position_id);
      }
      return false;
   }

   RavaJournalReplayResult recovered_journal;
   if(!RavaJournalReplay(recovered_journal, recovery_reason) ||
      recovered_journal.incomplete_final_record)
   {
      g_halted = true;
      Print("Rava collector halted: journal replay failed after out-of-order exit recovery: ",
            recovery_reason);
      return false;
   }

   bool exact_exit_found = false;
   for(int event_index = 0;
       event_index < ArraySize(recovered_journal.events); event_index++)
   {
      const RavaJournalEvent event = recovered_journal.events[event_index];
      if(event.deal_id != (string)deal_id)
         continue;
      if(event.event_type != "POSITION_EXIT_RECORDED" ||
         event.order_id != (string)order_id ||
         event.position_id != (string)position_id ||
         event.local_request_id != g_snapshots[parent_index].local_request_id)
      {
         g_halted = true;
         Print("Rava collector halted: recovered live exit conflicts with exact broker lineage.");
         return false;
      }
      exact_exit_found = true;
   }

   if(!exact_exit_found)
   {
      g_halted = true;
      Print("Rava collector halted: broker exit was not represented by exact recovered journal evidence; deal=",
            deal_id);
      return false;
   }
   return true;
}

void OnTradeTransaction(const MqlTradeTransaction &trans,
                         const MqlTradeRequest &request,
                         const MqlTradeResult &result)
{
   if(!EnableDemoExperiments)
      return;
   if(g_rava_execution_lock_handle == INVALID_HANDLE)
   {
      g_halted = true;
      Print("Rava collector halted: trade callback received without the exclusive host lock.");
      return;
   }
   if(trans.type != TRADE_TRANSACTION_DEAL_ADD || trans.deal == 0)
      return;
   if(!HistoryDealSelect(trans.deal))
   {
      g_halted = true;
      Print("Rava collector halted: could not read transaction deal history; deal=", trans.deal,
            "; error=", GetLastError());
      return;
   }

   long deal_type = -1;
   long entry_type = -1;
   long magic_value = -1;
   long position_id = 0;
   long reason_code = -1;
   long order_value = 0;
   long deal_time_msc = -1;
   string symbol = "";
   double fill_price = 0.0;
   double volume = 0.0;
   if(!HistoryDealGetInteger(trans.deal, DEAL_TYPE, deal_type) ||
      !HistoryDealGetInteger(trans.deal, DEAL_ENTRY, entry_type) ||
      !HistoryDealGetInteger(trans.deal, DEAL_MAGIC, magic_value) ||
      !HistoryDealGetInteger(trans.deal, DEAL_POSITION_ID, position_id) ||
      !HistoryDealGetInteger(trans.deal, DEAL_REASON, reason_code) ||
      !HistoryDealGetInteger(trans.deal, DEAL_ORDER, order_value) ||
      !HistoryDealGetInteger(trans.deal, DEAL_TIME_MSC, deal_time_msc) ||
      !HistoryDealGetString(trans.deal, DEAL_SYMBOL, symbol) ||
      !HistoryDealGetDouble(trans.deal, DEAL_PRICE, fill_price) ||
      !HistoryDealGetDouble(trans.deal, DEAL_VOLUME, volume))
   {
      g_halted = true;
      Print("Rava collector halted: one or more required deal properties could not be read.");
      return;
   }

   if(deal_type != DEAL_TYPE_BUY && deal_type != DEAL_TYPE_SELL)
      return;
   if(symbol != RAVA_SYMBOL)
      return;

   ulong magic = (ulong)magic_value;
   ulong order_id = (ulong)order_value;
   string deal_side = (deal_type == DEAL_TYPE_BUY ? "buy" : "sell");
   if(order_id == 0 || position_id <= 0 || reason_code < 0 ||
      deal_time_msc < 0 || !MathIsValidNumber(fill_price) ||
      !MathIsValidNumber(volume) || fill_price <= 0.0 || volume <= 0.0)
   {
      g_halted = true;
      Print("Rava collector halted: transaction deal has invalid position or execution properties.");
      return;
   }

   // Reversal/in-out semantics are deliberately unsupported. If the deal
   // touches a known owned position or carries our magic, stop fail-closed.
   if(entry_type == DEAL_ENTRY_INOUT)
   {
      int owned_index = -1;
      if(magic == MagicNumber ||
         FindEntrySnapshotByPositionId(position_id, owned_index))
      {
         g_halted = true;
         Print("Rava collector halted: DEAL_ENTRY_INOUT is unsupported for position lineage.");
      }
      return;
   }

   int server_offset = ServerUtcOffsetSeconds();
   if(server_offset == 2147483647)
   {
      g_halted = true;
      Print("Rava collector halted: could not capture observed server UTC offset for deal.");
      return;
   }
   string deal_time_utc = IsoUtcFromServerMilliseconds(deal_time_msc, server_offset);
   string event_time = CurrentUtcIso();
   if(deal_time_utc == "" || event_time == "")
   {
      g_halted = true;
      Print("Rava collector halted: could not normalize deal UTC or observation time.");
      return;
   }

   if(entry_type == DEAL_ENTRY_IN)
   {
      if(magic != MagicNumber)
         return;
      int snapshot_index = FindSnapshot(order_id);
      if(snapshot_index < 0 || g_snapshots[snapshot_index].role != "entry")
      {
         g_halted = true;
         Print("Rava collector halted: owned entry deal has no exact prepared entry snapshot; deal=",
               trans.deal, "; order=", order_id);
         return;
      }
      if(g_snapshots[snapshot_index].position_id != 0 &&
         g_snapshots[snapshot_index].position_id != position_id)
      {
         g_halted = true;
         Print("Rava collector halted: one entry request resolved to multiple position identifiers.");
         return;
      }
      g_snapshots[snapshot_index].position_id = position_id;
      RavaJournalReplayResult entry_journal;
      string entry_replay_reason = "";
      if(!RavaJournalReplay(entry_journal, entry_replay_reason) ||
         entry_journal.incomplete_final_record)
      {
         g_halted = true;
         Print("Rava collector halted: journal could not be replayed before entry-deal deduplication: ",
               entry_replay_reason);
         return;
      }
      for(int prior = 0; prior < ArraySize(entry_journal.events); prior++)
      {
         const RavaJournalEvent prior_event = entry_journal.events[prior];
         if(prior_event.deal_id != (string)trans.deal)
            continue;
         if(prior_event.event_type != "DEAL_RECORDED" ||
            prior_event.order_id != (string)order_id ||
            prior_event.position_id != (string)position_id ||
            MathAbs(StringToDouble(prior_event.fill_price) - fill_price) > 0.00000001 ||
            MathAbs(StringToDouble(prior_event.fill_volume_lots) - volume) > 0.00000001 ||
            (long)StringToInteger(prior_event.deal_time_msc) != deal_time_msc)
         {
            g_halted = true;
            Print("Rava collector halted: repeated entry deal ticket conflicts with journaled execution.");
            return;
         }
         return; // Exact broker deal retry was already journaled and exported.
      }
      if(deal_side != g_snapshots[snapshot_index].side)
      {
         g_halted = true;
         Print("Rava collector halted: entry deal direction conflicts with prepared request.");
         return;
      }
      if(!AppendDealRecorded(g_snapshots[snapshot_index], trans.deal, position_id,
                             fill_price, volume, deal_time_msc, deal_time_utc,
                             server_offset, event_time))
      {
         g_halted = true;
         Print("Rava collector halted: entry deal journal append failed.");
         return;
      }
      if(!AppendFill(trans.deal, order_id, deal_side,
                     g_snapshots[snapshot_index].bid,
                     g_snapshots[snapshot_index].ask,
                     fill_price, volume, deal_time_msc,
                     event_time, deal_time_utc,
                     server_offset, "observed", "entry",
                     g_snapshots[snapshot_index].request_time))
      {
         g_halted = true;
         Print("Rava collector halted: journaled entry deal could not be exported to CSV.");
      }
      return;
   }

   if(entry_type == DEAL_ENTRY_OUT_BY)
   {
      int close_by_parent = -1;
      if(magic == MagicNumber ||
         FindEntrySnapshotByPositionId(position_id, close_by_parent))
      {
         g_halted = true;
         Print("Rava collector halted: DEAL_ENTRY_OUT_BY close-by semantics are unsupported.");
      }
      return;
   }
   if(entry_type != DEAL_ENTRY_OUT)
   {
      int unknown_entry_parent = -1;
      if(magic == MagicNumber ||
         FindEntrySnapshotByPositionId(position_id, unknown_entry_parent))
      {
         g_halted = true;
         Print("Rava collector halted: owned position deal has an unsupported broker entry type; entry=",
               entry_type);
      }
      return;
   }

   int parent_index = -1;
   if(!FindEntrySnapshotByPositionId(position_id, parent_index))
   {
      if(!RecoverUnmatchedLiveExit(trans.deal, order_id, position_id, magic))
         return;
      if(!FindEntrySnapshotByPositionId(position_id, parent_index))
      {
         g_halted = true;
         Print("Rava collector halted: exact history recovery did not restore the live exit parent.");
         return;
      }
   }

   const QuoteSnapshot parent_entry = g_snapshots[parent_index];
   string expected_exit_side =
      (parent_entry.side == "buy" ? "sell" : "buy");
   if(deal_side != expected_exit_side)
   {
      g_halted = true;
      Print("Rava collector halted: broker exit direction conflicts with parent position.");
      return;
   }

   string exit_local_request_id = "";
   int exit_snapshot_index = FindSnapshot(order_id);
   if(exit_snapshot_index >= 0)
   {
      const QuoteSnapshot exit_snapshot = g_snapshots[exit_snapshot_index];
      if(exit_snapshot.role != "timed_exit" ||
         exit_snapshot.position_id != position_id ||
         exit_snapshot.parent_local_request_id != parent_entry.local_request_id)
      {
         g_halted = true;
         Print("Rava collector halted: exit order snapshot conflicts with exact position lineage.");
         return;
      }
      exit_local_request_id = exit_snapshot.local_request_id;
   }

   RavaJournalReplayResult exit_journal;
   string exit_replay_reason = "";
   if(!RavaJournalReplay(exit_journal, exit_replay_reason) ||
      exit_journal.incomplete_final_record)
   {
      g_halted = true;
      Print("Rava collector halted: journal could not be replayed before exit-deal deduplication: ",
            exit_replay_reason);
      return;
   }
   for(int prior = 0; prior < ArraySize(exit_journal.events); prior++)
   {
      const RavaJournalEvent prior_event = exit_journal.events[prior];
      if(prior_event.deal_id != (string)trans.deal)
         continue;
      if(prior_event.event_type != "POSITION_EXIT_RECORDED" ||
         prior_event.local_request_id != parent_entry.local_request_id ||
         prior_event.order_id != (string)order_id ||
         prior_event.position_id != (string)position_id ||
         prior_event.exit_local_request_id != exit_local_request_id ||
         prior_event.deal_reason_code != (string)reason_code ||
         prior_event.side != deal_side ||
         MathAbs(StringToDouble(prior_event.fill_price) - fill_price) > 0.00000001 ||
         MathAbs(StringToDouble(prior_event.fill_volume_lots) - volume) > 0.00000001 ||
         (long)StringToInteger(prior_event.deal_time_msc) != deal_time_msc)
      {
         g_halted = true;
         Print("Rava collector halted: repeated exit deal ticket conflicts with journaled position lineage.");
         return;
      }
      if(!RavaCsvRebuildPositionExitCsv(exit_journal, exit_replay_reason))
      {
         g_halted = true;
         Print("Rava collector halted: idempotent exit CSV repair failed: ", exit_replay_reason);
      }
      return;
   }

   RavaJournalEvent exit_event;
   if(!AppendPositionExitRecorded(
         parent_entry, exit_local_request_id, order_id, trans.deal,
         position_id, reason_code, RavaNativeDealReasonToken(reason_code),
         deal_side, fill_price, volume, deal_time_msc, deal_time_utc,
         server_offset, event_time, exit_event))
   {
      g_halted = true;
      Print("Rava collector halted: independent position exit event could not be journaled.");
      return;
   }

   RavaJournalReplayResult updated_journal;
   string replay_reason = "";
   if(!RavaJournalReplay(updated_journal, replay_reason) ||
      !RavaCsvRebuildPositionExitCsv(updated_journal, replay_reason))
   {
      g_halted = true;
      Print("Rava collector halted: position exit CSV projection failed: ", replay_reason);
      return;
   }

   // Keep the duplicate-close guard until RefreshTimedCloseState verifies
   // the broker order is FILLED and no owned position remains. A partial
   // deal callback alone is not proof that the close order is complete.
}
