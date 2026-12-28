//+------------------------------------------------------------------+
//| Rava canonical event + wire cross-language golden test           |
//| Run as a Script in MetaEditor. Sends no orders.                   |
//+------------------------------------------------------------------+
#property strict
#include "../Rava_Journal_Event.mqh"
#include "../Rava_Journal_Wire.mqh"

void OnStart()
{
   const string filename = "Rava_Journal_Event_Golden.bin";
   RavaJournalEvent event;
   event.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   event.account_mode = "demo";
   event.account_type = "demo-standard";
   event.ask = "2650.20";
   event.bid = "2650.10";
   event.broker = "Test Broker";
   event.client_tag = "RAVA-TEST-1";
   event.deal_id = "";
   event.deal_server_utc_offset_seconds = "";
   event.deal_time_msc = "";
   event.deal_time_utc = "";
   event.deal_time_utc_status = "";
   event.event_id = "WIRE-REQUEST-1";
   event.event_time_utc = "2026-12-28T00:00:00Z";
   event.event_type = "REQUEST_PREPARED";
   event.fill_price = "";
   event.fill_volume_lots = "";
   event.local_request_id = "LOCAL-1";
   event.order_id = "";
   event.pip_size = "0.01";
   event.request_time_utc = "2026-12-28T00:00:00Z";
   event.requested_volume_lots = "0.01";
   event.role = "entry";
   event.server_utc_offset_seconds = "0";
   event.session = "london";
   event.side = "buy";
   event.state = "";
   event.symbol = "XAUUSD";
   event.volatility_regime = "normal";

   string event_json;
   if(!RavaJournalBuildCanonicalEvent(event, event_json))
   {
      Print("FAIL: canonical event validation/build failed.");
      return;
   }
   FileDelete(filename);
   if(!RavaJournalAppendCanonicalEvent(event_json, filename))
   {
      Print("FAIL: canonical event journal append failed; error=", GetLastError());
      return;
   }

   int handle = FileOpen(filename, FILE_READ | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
   {
      Print("FAIL: cannot reopen event golden vector; error=", GetLastError());
      return;
   }
   uchar actual[];
   int actual_size = (int)FileSize(handle);
   int read_count = (int)FileReadArray(handle, actual, 0, actual_size);
   FileClose(handle);
   if(read_count != actual_size)
   {
      Print("FAIL: short read. expected=", actual_size, " read=", read_count);
      return;
   }

   const string expected =
      "000002af:5e9947c0f0649f0d0b9ae9c89d40b9aec3a34f01c610f6430bf483cfb4302445:"
      "{\"event\":{\"account_mode\":\"demo\",\"account_type\":\"demo-standard\","
      "\"ask\":\"2650.20\",\"bid\":\"2650.10\",\"broker\":\"Test Broker\","
      "\"client_tag\":\"RAVA-TEST-1\",\"deal_id\":\"\","
      "\"deal_server_utc_offset_seconds\":\"\",\"deal_time_msc\":\"\","
      "\"deal_time_utc\":\"\",\"deal_time_utc_status\":\"\","
      "\"event_id\":\"WIRE-REQUEST-1\",\"event_time_utc\":\"2026-12-28T00:00:00Z\","
      "\"event_type\":\"REQUEST_PREPARED\",\"fill_price\":\"\","
      "\"fill_volume_lots\":\"\",\"local_request_id\":\"LOCAL-1\","
      "\"order_id\":\"\",\"pip_size\":\"0.01\","
      "\"request_time_utc\":\"2026-12-28T00:00:00Z\","
      "\"requested_volume_lots\":\"0.01\",\"role\":\"entry\","
      "\"server_utc_offset_seconds\":\"0\",\"session\":\"london\","
      "\"side\":\"buy\",\"state\":\"\",\"symbol\":\"XAUUSD\","
      "\"volatility_regime\":\"normal\"},\"schema_version\":2}\\n";
   uchar expected_bytes[];
   int expected_count = StringToCharArray(expected, expected_bytes, 0,
                                          StringLen(expected), CP_UTF8);
   if(expected_count != ArraySize(expected_bytes) ||
      expected_count != ArraySize(actual))
   {
      Print("FAIL: byte length mismatch. expected=", expected_count,
            " actual=", ArraySize(actual));
      return;
   }
   for(int i = 0; i < expected_count; i++)
   {
      if(actual[i] != expected_bytes[i])
      {
         Print("FAIL: byte mismatch at offset ", i,
               " expected=", (int)expected_bytes[i],
               " actual=", (int)actual[i]);
         return;
      }
   }
   Print("PASS: canonical event serializer and journal writer match Python golden bytes.");
}
