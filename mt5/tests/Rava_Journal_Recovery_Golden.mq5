//+------------------------------------------------------------------+
//| Native journal reader golden test                                |
//| Order-free script: writes a fixture and replays it locally.      |
//+------------------------------------------------------------------+
#property strict
#include "../Rava_Journal_Csv.mqh"

void OnStart()
{
   const string filename = "Rava_Journal_Recovery_Golden.bin";
   FileDelete(filename);

   RavaJournalEvent event;
   event.account_mode = "demo";
   event.account_type = "demo-standard";
   event.ask = "2650.20";
   event.bid = "2650.10";
   event.broker = "Test Broker";
   event.client_tag = "RAVA-TEST-1";
   event.deal_id = "";
   event.deal_time_msc = "";
   event.event_id = "RECOVERY-GOLDEN-1";
   event.event_time_utc = "2026-12-28T00:00:00Z";
   event.event_type = "REQUEST_PREPARED";
   event.fill_price = "";
   event.fill_volume_lots = "";
   event.local_request_id = "LOCAL-RECOVERY-1";
   event.order_id = "";
   event.pip_size = "0.01";
   event.request_time_utc = "2026-12-28T00:00:00Z";
   event.requested_volume_lots = "0.01";
   event.role = "entry";
   event.session = "london";
   event.side = "buy";
   event.state = "";
   event.symbol = "XAUUSD";
   event.volatility_regime = "normal";

   string event_json = "";
   if(!RavaJournalBuildCanonicalEvent(event, event_json) ||
      !RavaJournalAppendCanonicalEvent(event_json, filename))
   {
      Print("FAIL: could not write native recovery golden event.");
      return;
   }

   RavaJournalReplayResult replay;
   string reason = "";
   if(!RavaJournalReplay(replay, reason, filename))
   {
      Print("FAIL: native journal replay rejected golden event: ", reason);
      return;
   }
   if(ArraySize(replay.events) != 1 ||
      replay.events[0].event_id != "RECOVERY-GOLDEN-1" ||
      replay.incomplete_final_record ||
      replay.valid_byte_boundary <= 0)
   {
      Print("FAIL: native journal replay result does not match golden event.");
      return;
   }

   // A short final header is reported separately, never mistaken for a
   // complete record and never silently repaired by the reader.
   int handle = FileOpen(filename,
                         FILE_READ | FILE_WRITE | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE || !FileSeek(handle, 0, SEEK_END))
   {
      if(handle != INVALID_HANDLE)
         FileClose(handle);
      Print("FAIL: cannot append torn-tail fixture.");
      return;
   }
   uchar torn_tail[4];
   torn_tail[0] = 48;
   torn_tail[1] = 48;
   torn_tail[2] = 48;
   torn_tail[3] = 48;
   uint written = FileWriteArray(handle, torn_tail, 0, 4);
   FileFlush(handle);
   FileClose(handle);
   if(written != 4)
   {
      Print("FAIL: could not write torn-tail fixture.");
      return;
   }

   RavaJournalReplayResult torn_replay;
   if(!RavaJournalReplay(torn_replay, reason, filename) ||
      !torn_replay.incomplete_final_record ||
      torn_replay.valid_byte_boundary <= 0 ||
      ArraySize(torn_replay.events) != 1)
   {
      Print("FAIL: incomplete final record was not isolated: ", reason);
      return;
   }

   FileDelete(filename);

   // CSV golden checks are order-free and do not touch the production exports.
   string expected_request_header =
      "request_time_utc,broker,account_type,account_mode,symbol,side,role,bid,ask,volume_lots,pip_size,order_id,session,volatility_regime\n";
   string expected_fill_header =
      "timestamp,broker,account_type,account_mode,symbol,session,side,execution_type,bid,ask,reference_price,fill_price,spread_price,volume_lots,pip_size,volatility_regime,deal_id,order_id,order_role,request_time_utc,deal_time_msc\n";
   if(RavaCsvRequestHeader() != expected_request_header ||
      RavaCsvFillHeader() != expected_fill_header)
   {
      Print("FAIL: native CSV headers do not match the canonical field order.");
      return;
   }
   if(RavaCsvEscapeField("Broker, A") != "\"Broker, A\"" ||
      RavaCsvEscapeField("A\"B") != "\"A\"\"B\"" ||
      RavaCsvEscapeField("Börse") != "Börse")
   {
      Print("FAIL: native CSV quoting or Unicode preservation is incorrect.");
      return;
   }

   Print("PASS: native journal replay, CSV headers, and CSV escaping match golden contracts.");
}
