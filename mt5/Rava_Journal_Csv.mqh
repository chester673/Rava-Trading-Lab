//+------------------------------------------------------------------+
//| Deterministic UTF-8 CSV projections from the validated MT5 journal|
//| The append-only journal remains the sole source of truth.        |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_CSV_MQH
#define RAVA_JOURNAL_CSV_MQH

#include "Rava_Journal_Recovery.mqh"

#define RAVA_REQUEST_CSV_FIELD_COUNT 14
#define RAVA_FILL_CSV_FIELD_COUNT 21

#define RAVA_REQUEST_CSV_FILE "Rava_XAUUSD_requests.csv"
#define RAVA_FILL_CSV_FILE "Rava_XAUUSD_fills.csv"
#define RAVA_REQUEST_CSV_STAGE "Rava_XAUUSD_requests.csv.tmp"
#define RAVA_FILL_CSV_STAGE "Rava_XAUUSD_fills.csv.tmp"

string RavaCsvEscapeField(const string value)
{
   bool quote = false;
   string escaped = "";
   for(int i = 0; i < StringLen(value); i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch == 34)
      {
         // RFC-style CSV escaping doubles an embedded quote: "".
         escaped += "\"\"";
         quote = true;
      }
      else if(ch >= 0xD800 && ch <= 0xDBFF && i + 1 < StringLen(value))
      {
         ushort low = (ushort)StringGetCharacter(value, i + 1);
         if(low >= 0xDC00 && low <= 0xDFFF)
         {
            escaped += StringSubstr(value, i, 2);
            i++;
         }
         else
            escaped += StringSubstr(value, i, 1);
      }
      else
      {
         escaped += StringSubstr(value, i, 1);
         if(ch == 44 || ch == 10 || ch == 13)
            quote = true;
      }
   }
   if(quote)
      return "\"" + escaped + "\"";
   return escaped;
}

string RavaCsvBuildRow(const string &fields[], const int count)
{
   string row = "";
   for(int i = 0; i < count; i++)
   {
      if(i > 0)
         row += ",";
      row += RavaCsvEscapeField(fields[i]);
   }
   return row + "\n";
}

string RavaCsvRequestHeader()
{
   string fields[RAVA_REQUEST_CSV_FIELD_COUNT];
   fields[0] = "request_time_utc";
   fields[1] = "broker";
   fields[2] = "account_type";
   fields[3] = "account_mode";
   fields[4] = "symbol";
   fields[5] = "side";
   fields[6] = "role";
   fields[7] = "bid";
   fields[8] = "ask";
   fields[9] = "volume_lots";
   fields[10] = "pip_size";
   fields[11] = "order_id";
   fields[12] = "session";
   fields[13] = "volatility_regime";
   return RavaCsvBuildRow(fields, RAVA_REQUEST_CSV_FIELD_COUNT);
}

string RavaCsvFillHeader()
{
   string fields[RAVA_FILL_CSV_FIELD_COUNT];
   fields[0] = "timestamp";
   fields[1] = "broker";
   fields[2] = "account_type";
   fields[3] = "account_mode";
   fields[4] = "symbol";
   fields[5] = "session";
   fields[6] = "side";
   fields[7] = "execution_type";
   fields[8] = "bid";
   fields[9] = "ask";
   fields[10] = "reference_price";
   fields[11] = "fill_price";
   fields[12] = "spread_price";
   fields[13] = "volume_lots";
   fields[14] = "pip_size";
   fields[15] = "volatility_regime";
   fields[16] = "deal_id";
   fields[17] = "order_id";
   fields[18] = "order_role";
   fields[19] = "request_time_utc";
   fields[20] = "deal_time_msc";
   return RavaCsvBuildRow(fields, RAVA_FILL_CSV_FIELD_COUNT);
}

bool RavaCsvRequired(const string value)
{
   string normalized = value;
   StringTrimLeft(normalized);
   StringTrimRight(normalized);
   return (StringLen(normalized) > 0);
}

bool RavaCsvPositiveNumber(const string value, double &parsed)
{
   if(!RavaCsvRequired(value))
      return false;
   int digits = 0;
   int dots = 0;
   for(int i = 0; i < StringLen(value); i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch >= 48 && ch <= 57)
         digits++;
      else if(ch == 46)
         dots++;
      else
         return false;
   }
   if(digits == 0 || dots > 1)
      return false;
   parsed = StringToDouble(value);
   return (MathIsValidNumber(parsed) && parsed > 0.0);
}

bool RavaCsvNonNegativeInteger(const string value)
{
   if(!RavaCsvRequired(value))
      return false;
   for(int i = 0; i < StringLen(value); i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch < 48 || ch > 57)
         return false;
   }
   return true;
}

string RavaCsvDealTimestampUtc(const string deal_time_msc)
{
   if(!RavaCsvNonNegativeInteger(deal_time_msc))
      return "";
   long milliseconds = StringToInteger(deal_time_msc);
   datetime deal_server_time = (datetime)(milliseconds / 1000);
   long server_gmt_offset = (long)(TimeTradeServer() - TimeGMT());
   datetime utc_time = (datetime)((long)deal_server_time - server_gmt_offset);
   string timestamp = TimeToString(utc_time, TIME_DATE | TIME_SECONDS);
   StringReplace(timestamp, ".", "-");
   StringReplace(timestamp, " ", "T");
   return timestamp + "Z";
}

bool RavaCsvFindPrepared(const RavaJournalReplayResult &journal,
                         const string local_request_id,
                         RavaJournalEvent &prepared)
{
   int matches = 0;
   for(int i = 0; i < ArraySize(journal.events); i++)
   {
      if(journal.events[i].event_type == "REQUEST_PREPARED" &&
         journal.events[i].local_request_id == local_request_id)
      {
         prepared = journal.events[i];
         matches++;
      }
   }
   return (matches == 1);
}

bool RavaCsvFindOrderId(const RavaJournalReplayResult &journal,
                        const RavaJournalEvent &prepared,
                        string &order_id)
{
   order_id = "";
   int matches = 0;
   for(int i = 0; i < ArraySize(journal.events); i++)
   {
      RavaJournalEvent event = journal.events[i];
      if((event.event_type == "ORDER_BOUND" ||
          event.event_type == "ORDER_RECOVERED") &&
         event.local_request_id == prepared.local_request_id)
      {
         if(event.client_tag != prepared.client_tag ||
            !RavaCsvRequired(event.order_id))
            return false;
         if(order_id != "" && order_id != event.order_id)
            return false;
         order_id = event.order_id;
         matches++;
      }
   }
   return (matches >= 1 && order_id != "");
}

bool RavaCsvRequestRow(const RavaJournalReplayResult &journal,
                       const RavaJournalEvent &prepared,
                       string &row)
{
   string order_id = "";
   if(!RavaCsvFindOrderId(journal, prepared, order_id))
      return false;

   double bid = 0.0, ask = 0.0, volume = 0.0, pip_size = 0.0;
   if(!RavaCsvRequired(prepared.request_time_utc) ||
      !RavaCsvRequired(prepared.broker) ||
      !RavaCsvRequired(prepared.account_type) ||
      prepared.account_mode != "demo" ||
      prepared.symbol != "XAUUSD" ||
      (prepared.side != "buy" && prepared.side != "sell") ||
      !RavaCsvRequired(prepared.role) ||
      !RavaCsvPositiveNumber(prepared.bid, bid) ||
      !RavaCsvPositiveNumber(prepared.ask, ask) || ask < bid ||
      !RavaCsvPositiveNumber(prepared.requested_volume_lots, volume) ||
      !RavaCsvPositiveNumber(prepared.pip_size, pip_size) ||
      !RavaCsvRequired(prepared.session) ||
      !RavaCsvRequired(prepared.volatility_regime))
      return false;

   string fields[RAVA_REQUEST_CSV_FIELD_COUNT];
   fields[0] = prepared.request_time_utc;
   fields[1] = prepared.broker;
   fields[2] = prepared.account_type;
   fields[3] = prepared.account_mode;
   fields[4] = prepared.symbol;
   fields[5] = prepared.side;
   fields[6] = prepared.role;
   fields[7] = DoubleToString(bid, _Digits);
   fields[8] = DoubleToString(ask, _Digits);
   fields[9] = DoubleToString(volume, 8);
   fields[10] = DoubleToString(pip_size, 8);
   fields[11] = order_id;
   fields[12] = prepared.session;
   fields[13] = prepared.volatility_regime;
   row = RavaCsvBuildRow(fields, RAVA_REQUEST_CSV_FIELD_COUNT);
   return true;
}

bool RavaCsvFillRow(const RavaJournalReplayResult &journal,
                    const RavaJournalEvent &deal_event,
                    string &row)
{
   if(deal_event.event_type != "DEAL_RECORDED" ||
      !RavaCsvRequired(deal_event.local_request_id) ||
      !RavaCsvRequired(deal_event.order_id) ||
      !RavaCsvRequired(deal_event.deal_id) ||
      !RavaCsvRequired(deal_event.event_time_utc) ||
      !RavaCsvNonNegativeInteger(deal_event.deal_time_msc))
      return false;

   RavaJournalEvent prepared;
   if(!RavaCsvFindPrepared(journal, deal_event.local_request_id, prepared))
      return false;
   string order_id = "";
   if(!RavaCsvFindOrderId(journal, prepared, order_id) ||
      order_id != deal_event.order_id)
      return false;

   double bid = 0.0, ask = 0.0, fill_price = 0.0;
   double fill_volume = 0.0, pip_size = 0.0;
   if(prepared.account_mode != "demo" || prepared.symbol != "XAUUSD" ||
      (prepared.side != "buy" && prepared.side != "sell") ||
      !RavaCsvRequired(prepared.broker) ||
      !RavaCsvRequired(prepared.account_type) ||
      !RavaCsvRequired(prepared.session) ||
      !RavaCsvRequired(prepared.role) ||
      !RavaCsvRequired(prepared.request_time_utc) ||
      !RavaCsvRequired(prepared.volatility_regime) ||
      !RavaCsvPositiveNumber(prepared.bid, bid) ||
      !RavaCsvPositiveNumber(prepared.ask, ask) || ask < bid ||
      !RavaCsvPositiveNumber(prepared.pip_size, pip_size) ||
      !RavaCsvPositiveNumber(deal_event.fill_price, fill_price) ||
      !RavaCsvPositiveNumber(deal_event.fill_volume_lots, fill_volume))
      return false;

   double reference_price = (prepared.side == "buy" ? ask : bid);
   string deal_timestamp = RavaCsvDealTimestampUtc(deal_event.deal_time_msc);
   if(deal_timestamp == "")
      return false;
   string fields[RAVA_FILL_CSV_FIELD_COUNT];
   fields[0] = deal_timestamp;
   fields[1] = prepared.broker;
   fields[2] = prepared.account_type;
   fields[3] = prepared.account_mode;
   fields[4] = prepared.symbol;
   fields[5] = prepared.session;
   fields[6] = prepared.side;
   fields[7] = "market";
   fields[8] = DoubleToString(bid, _Digits);
   fields[9] = DoubleToString(ask, _Digits);
   fields[10] = DoubleToString(reference_price, _Digits);
   fields[11] = DoubleToString(fill_price, _Digits);
   fields[12] = DoubleToString(ask - bid, _Digits);
   fields[13] = DoubleToString(fill_volume, 8);
   fields[14] = DoubleToString(pip_size, 8);
   fields[15] = prepared.volatility_regime;
   fields[16] = deal_event.deal_id;
   fields[17] = order_id;
   fields[18] = prepared.role;
   fields[19] = prepared.request_time_utc;
   fields[20] = deal_event.deal_time_msc;
   row = RavaCsvBuildRow(fields, RAVA_FILL_CSV_FIELD_COUNT);
   return true;
}

bool RavaCsvWriteUtf8(const string filename, const string content,
                      string &reason)
{
   ResetLastError();
   int handle = FileOpen(filename, FILE_WRITE | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
   {
      reason = "could not open CSV staging file: " + filename +
               "; error=" + (string)GetLastError();
      return false;
   }

   uchar bytes[];
   int converted = StringToCharArray(content, bytes, 0, WHOLE_ARRAY, CP_UTF8);
   if(converted <= 0 || ArrayResize(bytes, converted - 1) != converted - 1)
   {
      FileClose(handle);
      reason = "could not encode CSV staging content as UTF-8";
      return false;
   }

   ResetLastError();
   uint written = FileWriteArray(handle, bytes, 0, ArraySize(bytes));
   int write_error = GetLastError();
   if(written != (uint)ArraySize(bytes) || write_error != 0)
   {
      FileClose(handle);
      reason = "incomplete CSV staging write: " + filename;
      return false;
   }
   ResetLastError();
   FileFlush(handle);
   int flush_error = GetLastError();
   FileClose(handle);
   if(flush_error != 0)
   {
      reason = "CSV staging flush failed: " + filename;
      return false;
   }
   return true;
}

bool RavaCsvRemoveStage(const string filename)
{
   if(!FileIsExist(filename))
      return true;
   return FileDelete(filename);
}

bool RavaCsvStageRequest(const RavaJournalReplayResult &journal,
                         string &reason)
{
   string content =
      "request_time_utc,broker,account_type,account_mode,symbol,side,role,bid,ask,volume_lots,pip_size,order_id,session,volatility_regime\n";
   for(int i = 0; i < ArraySize(journal.events); i++)
   {
      if(journal.events[i].event_type != "REQUEST_PREPARED")
         continue;
      string row = "";
      if(!RavaCsvRequestRow(journal, journal.events[i], row))
      {
         reason = "request CSV projection contains missing or conflicting journal fields";
         return false;
      }
      content += row;
   }
   return RavaCsvWriteUtf8(RAVA_REQUEST_CSV_STAGE, content, reason);
}

bool RavaCsvStageFill(const RavaJournalReplayResult &journal,
                      string &reason)
{
   string content =
      "timestamp,broker,account_type,account_mode,symbol,session,side,execution_type,bid,ask,reference_price,fill_price,spread_price,volume_lots,pip_size,volatility_regime,deal_id,order_id,order_role,request_time_utc,deal_time_msc\n";
   for(int i = 0; i < ArraySize(journal.events); i++)
   {
      if(journal.events[i].event_type != "DEAL_RECORDED")
         continue;
      string row = "";
      if(!RavaCsvFillRow(journal, journal.events[i], row))
      {
         reason = "fill CSV projection contains missing or conflicting journal fields";
         return false;
      }
      content += row;
   }
   return RavaCsvWriteUtf8(RAVA_FILL_CSV_STAGE, content, reason);
}

bool RavaRebuildRequestCsv(const RavaJournalReplayResult &journal,
                           const RavaNativeRecoveryState &state,
                           string &reason)
{
   reason = "";
   if(journal.incomplete_final_record || state.status != RAVA_NATIVE_RECOVERY_OK ||
      state.unresolved_requests != 0)
   {
      reason = "request CSV export refused: journal or broker recovery is unresolved";
      return false;
   }
   if(!RavaCsvRemoveStage(RAVA_REQUEST_CSV_STAGE))
   {
      reason = "could not remove stale request CSV staging file";
      return false;
   }
   if(!RavaCsvStageRequest(journal, reason))
      return false;
   if(!FileMove(RAVA_REQUEST_CSV_STAGE, 0, RAVA_REQUEST_CSV_FILE, FILE_REWRITE))
   {
      reason = "could not replace request CSV destination; error=" +
               (string)GetLastError();
      FileDelete(RAVA_REQUEST_CSV_STAGE);
      return false;
   }
   return true;
}

bool RavaRebuildFillCsv(const RavaJournalReplayResult &journal,
                        const RavaNativeRecoveryState &state,
                        string &reason)
{
   reason = "";
   if(journal.incomplete_final_record || state.status != RAVA_NATIVE_RECOVERY_OK ||
      state.unresolved_requests != 0)
   {
      reason = "fill CSV export refused: journal or broker recovery is unresolved";
      return false;
   }
   if(!RavaCsvRemoveStage(RAVA_FILL_CSV_STAGE))
   {
      reason = "could not remove stale fill CSV staging file";
      return false;
   }
   if(!RavaCsvStageFill(journal, reason))
      return false;
   if(!FileMove(RAVA_FILL_CSV_STAGE, 0, RAVA_FILL_CSV_FILE, FILE_REWRITE))
   {
      reason = "could not replace fill CSV destination; error=" +
               (string)GetLastError();
      FileDelete(RAVA_FILL_CSV_STAGE);
      return false;
   }
   return true;
}

// Both complete projections are staged and flushed before either destination
// is replaced. Each FileMove replaces one file; the pair is not transactional.
// If interrupted between moves, the next startup deterministically repairs it.
bool RavaRebuildRecoveredCsvs(const RavaJournalReplayResult &journal,
                              const RavaNativeRecoveryState &state,
                              string &reason)
{
   reason = "";
   if(journal.incomplete_final_record || state.status != RAVA_NATIVE_RECOVERY_OK ||
      state.unresolved_requests != 0)
   {
      reason = "CSV rebuild refused while native recovery is unresolved or torn";
      return false;
   }

   if(!RavaCsvRemoveStage(RAVA_REQUEST_CSV_STAGE) ||
      !RavaCsvRemoveStage(RAVA_FILL_CSV_STAGE))
   {
      reason = "could not clear stale CSV staging files";
      return false;
   }

   // stage request projection first, then stage fill projection; do not touch
   // either destination until both complete files have been written and flushed.
   if(!RavaCsvStageRequest(journal, reason))
   {
      FileDelete(RAVA_REQUEST_CSV_STAGE);
      return false;
   }
   if(!RavaCsvStageFill(journal, reason))
   {
      FileDelete(RAVA_REQUEST_CSV_STAGE);
      FileDelete(RAVA_FILL_CSV_STAGE);
      return false;
   }

   ResetLastError();
   if(!FileMove(RAVA_REQUEST_CSV_STAGE, 0, RAVA_REQUEST_CSV_FILE, FILE_REWRITE))
   {
      reason = "could not replace request CSV destination; error=" +
               (string)GetLastError();
      FileDelete(RAVA_REQUEST_CSV_STAGE);
      FileDelete(RAVA_FILL_CSV_STAGE);
      return false;
   }

   ResetLastError();
   if(!FileMove(RAVA_FILL_CSV_STAGE, 0, RAVA_FILL_CSV_FILE, FILE_REWRITE))
   {
      reason = "could not replace fill CSV destination; rerun recovery to repair pair; error=" +
               (string)GetLastError();
      FileDelete(RAVA_FILL_CSV_STAGE);
      return false;
   }
   return true;
}

#endif // RAVA_JOURNAL_CSV_MQH
