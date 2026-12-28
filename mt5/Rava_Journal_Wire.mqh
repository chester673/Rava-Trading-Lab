//+------------------------------------------------------------------+
//| Rava append-only journal wire writer                             |
//| Caller supplies compact JSON event object with lexically sorted  |
//| keys and correctly escaped UTF-8 string values.                  |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_WIRE_MQH
#define RAVA_JOURNAL_WIRE_MQH

#ifndef RAVA_JOURNAL_SCHEMA_VERSION
#define RAVA_JOURNAL_SCHEMA_VERSION 3
#endif
#define RAVA_JOURNAL_FILE "Rava_XAUUSD_journal.bin"

bool RavaBytesToLowerHex(const uchar &bytes[], string &hex)
{
   hex = "";
   for(int i = 0; i < ArraySize(bytes); i++)
      hex += StringFormat("%02x", (int)bytes[i]);
   return true;
}

// event_json must be canonical compact JSON with sorted object keys.
// The envelope order matches Python json.dumps(sort_keys=True).
bool RavaJournalAppendCanonicalEvent(const string event_json,
                                     const string filename = RAVA_JOURNAL_FILE)
{
   if(StringLen(event_json) < 2 ||
      StringGetCharacter(event_json, 0) != 123 ||
      StringGetCharacter(event_json, StringLen(event_json) - 1) != 125)
      return false;

   // Preserve the exact historical envelope version for v1/v2 golden
   // events. New v3 event objects carry the position_id key even when blank.
   int schema_version = 1;
   if(StringFind(event_json, "\"position_id\":") >= 0)
      schema_version = 3;
   else if(StringFind(event_json, "\"server_utc_offset_seconds\":") >= 0)
      schema_version = 2;

   string payload = "{\"event\":" + event_json +
                    ",\"schema_version\":" +
                    IntegerToString(schema_version) + "}";

   uchar payload_bytes[];
   int payload_count = StringToCharArray(payload, payload_bytes, 0,
                                          StringLen(payload), CP_UTF8);
   if(payload_count <= 0 || payload_count != ArraySize(payload_bytes))
      return false;

   uchar empty_key[];
   uchar digest_bytes[];
   int digest_count = CryptEncode(CRYPT_HASH_SHA256, payload_bytes,
                                  empty_key, digest_bytes);
   if(digest_count != 32 || ArraySize(digest_bytes) != 32)
      return false;

   string digest_hex;
   if(!RavaBytesToLowerHex(digest_bytes, digest_hex) ||
      StringLen(digest_hex) != 64)
      return false;

   string length_hex = StringFormat("%08x", payload_count);
   if(StringLen(length_hex) != 8)
      return false;

   string header = length_hex + ":" + digest_hex + ":";
   uchar header_bytes[];
   int header_count = StringToCharArray(header, header_bytes, 0,
                                        StringLen(header), CP_UTF8);
   if(header_count != 74 || ArraySize(header_bytes) != 74)
      return false;

   uchar newline_bytes[1];
   newline_bytes[0] = 10;

   int handle = FileOpen(filename,
                         FILE_READ | FILE_WRITE | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
      return false;
   // Never append behind a torn final record. Python replay deliberately
   // ignores an incomplete tail, but a later append would turn that tail
   // into interior corruption. Require an empty file or a complete LF boundary.
   ulong existing_size = FileSize(handle);
   if(existing_size > 0)
   {
      uchar last_byte[1];
      if(!FileSeek(handle, (long)(existing_size - 1), SEEK_SET) ||
         FileReadArray(handle, last_byte, 0, 1) != 1 ||
         last_byte[0] != 10)
      {
         FileClose(handle);
         return false;
      }
      FileFlush(handle);
   }

   if(!FileSeek(handle, 0, SEEK_END))
   {
      FileClose(handle);
      return false;
   }

   uint header_written = FileWriteArray(handle, header_bytes, 0, header_count);
   uint payload_written = 0;
   uint newline_written = 0;
   if(header_written == (uint)header_count)
      payload_written = FileWriteArray(handle, payload_bytes, 0, payload_count);
   if(header_written == (uint)header_count &&
      payload_written == (uint)payload_count)
      newline_written = FileWriteArray(handle, newline_bytes, 0, 1);

   bool complete = (header_written == (uint)header_count &&
                    payload_written == (uint)payload_count &&
                    newline_written == 1);
   if(complete)
      FileFlush(handle);
   FileClose(handle);
   return complete;
}

#endif // RAVA_JOURNAL_WIRE_MQH
