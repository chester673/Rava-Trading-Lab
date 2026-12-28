//+------------------------------------------------------------------+
//| Rava journal cross-language golden wire-vector test              |
//| Run as a Script in MetaEditor. Sends no orders.                   |
//+------------------------------------------------------------------+
#property strict
#include "../Rava_Journal_Wire.mqh"

void OnStart()
{
   const string filename = "Rava_Journal_Wire_Golden.bin";
   const string event_json =
      "{\"deal_server_utc_offset_seconds\":\"\","
      "\"deal_time_utc\":\"\","
      "\"deal_time_utc_status\":\"\","
      "\"event_id\":\"WIRE-1\","
      "\"event_time_utc\":\"2026-12-28T00:00:00Z\","
      "\"event_type\":\"REQUEST_PREPARED\","
      "\"server_utc_offset_seconds\":\"0\"}";

   FileDelete(filename);
   if(!RavaJournalAppendCanonicalEvent(event_json, filename))
   {
      Print("FAIL: journal wire append failed; error=", GetLastError());
      return;
   }

   int handle = FileOpen(filename, FILE_READ | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
   {
      Print("FAIL: cannot reopen golden vector; error=", GetLastError());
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
      "000000eb:6f57fa8898fd0e2b250702c7169341d4bcfbde21923b25e98e3c5108b3e3bb3f:"
      "{\"event\":{\"deal_server_utc_offset_seconds\":\"\","
      "\"deal_time_utc\":\"\",\"deal_time_utc_status\":\"\","
      "\"event_id\":\"WIRE-1\",\"event_time_utc\":\"2026-12-28T00:00:00Z\","
      "\"event_type\":\"REQUEST_PREPARED\",\"server_utc_offset_seconds\":\"0\"},"
      "\"schema_version\":2}\n";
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
   Print("PASS: MQL5 journal record matches Python golden wire vector byte-for-byte.");
}
