//+------------------------------------------------------------------+
//| Native, read-only MT5 execution journal replay                    |
//| Strictly reads the Python-compatible framed UTF-8 journal.        |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_RECOVERY_MQH
#define RAVA_JOURNAL_RECOVERY_MQH

#include "Rava_Journal_Event.mqh"
#include "Rava_Journal_Wire.mqh"

#define RAVA_JOURNAL_FRAME_HEADER_SIZE 74
#define RAVA_JOURNAL_EVENT_FIELD_COUNT 24

class RavaJournalReplayResult
{
public:
   RavaJournalEvent events[];
   int valid_byte_boundary;
   bool incomplete_final_record;
};

bool RavaJournalHexDigit(const uchar value, int &digit)
{
   if(value >= 48 && value <= 57)
   {
      digit = (int)value - 48;
      return true;
   }
   if(value >= 97 && value <= 102)
   {
      digit = (int)value - 97 + 10;
      return true;
   }
   return false;
}

bool RavaJournalParseHexLength(const uchar &bytes[], const int offset,
                               int &payload_length)
{
   payload_length = 0;
   if(offset < 0 || offset + 8 > ArraySize(bytes))
      return false;
   for(int i = 0; i < 8; i++)
   {
      int digit = 0;
      if(!RavaJournalHexDigit(bytes[offset + i], digit))
         return false;
      if(payload_length > (2147483647 - digit) / 16)
         return false;
      payload_length = payload_length * 16 + digit;
   }
   return true;
}

bool RavaJournalParseHex4(const string value, int &position, ushort &code)
{
   if(position + 4 > StringLen(value))
      return false;
   int result = 0;
   for(int i = 0; i < 4; i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, position++);
      int digit = -1;
      if(ch >= 48 && ch <= 57)
         digit = (int)ch - 48;
      else if(ch >= 97 && ch <= 102)
         digit = (int)ch - 97 + 10;
      else if(ch >= 65 && ch <= 70)
         digit = (int)ch - 65 + 10;
      if(digit < 0)
         return false;
      result = result * 16 + digit;
   }
   code = (ushort)result;
   return true;
}

// Read one JSON string. Invalid UTF-16, malformed escapes, and raw control
// characters are rejected. Valid surrogate pairs are preserved as UTF-16.
bool RavaJournalReadJsonString(const string json, int &position,
                               string &value)
{
   value = "";
   int length = StringLen(json);
   if(position >= length || StringGetCharacter(json, position) != 34)
      return false;
   position++;

   while(position < length)
   {
      ushort ch = (ushort)StringGetCharacter(json, position++);
      if(ch == 34)
         return true;

      if(ch == 92)
      {
         if(position >= length)
            return false;
         ushort escaped = (ushort)StringGetCharacter(json, position++);
         if(escaped == 34)
            value += "\"";
         else if(escaped == 92)
            value += "\\";
         else if(escaped == 47)
            value += "/";
         else if(escaped == 98)
            value += ShortToString(8);
         else if(escaped == 102)
            value += ShortToString(12);
         else if(escaped == 110)
            value += ShortToString(10);
         else if(escaped == 114)
            value += ShortToString(13);
         else if(escaped == 116)
            value += ShortToString(9);
         else if(escaped == 117)
         {
            ushort code = 0;
            if(!RavaJournalParseHex4(json, position, code))
               return false;
            if(code >= 0xD800 && code <= 0xDBFF)
            {
               if(position + 2 > length ||
                  StringGetCharacter(json, position) != 92 ||
                  StringGetCharacter(json, position + 1) != 117)
                  return false;
               position += 2;
               ushort low = 0;
               if(!RavaJournalParseHex4(json, position, low) ||
                  low < 0xDC00 || low > 0xDFFF)
                  return false;
               value += ShortToString(code);
               value += ShortToString(low);
            }
            else
            {
               if(code >= 0xDC00 && code <= 0xDFFF)
                  return false;
               value += ShortToString(code);
            }
         }
         else
            return false;
         continue;
      }

      if(ch < 32)
         return false;
      if(ch >= 0xD800 && ch <= 0xDBFF)
      {
         if(position >= length)
            return false;
         ushort low_raw = (ushort)StringGetCharacter(json, position);
         if(low_raw < 0xDC00 || low_raw > 0xDFFF)
            return false;
         value += ShortToString(ch);
         value += ShortToString(low_raw);
         position++;
      }
      else
      {
         if(ch >= 0xDC00 && ch <= 0xDFFF)
            return false;
         value += ShortToString(ch);
      }
   }
   return false;
}

string RavaJournalExpectedKey(const int index)
{
   switch(index)
   {
      case 0: return "account_mode";
      case 1: return "account_type";
      case 2: return "ask";
      case 3: return "bid";
      case 4: return "broker";
      case 5: return "client_tag";
      case 6: return "deal_id";
      case 7: return "deal_time_msc";
      case 8: return "event_id";
      case 9: return "event_time_utc";
      case 10: return "event_type";
      case 11: return "fill_price";
      case 12: return "fill_volume_lots";
      case 13: return "local_request_id";
      case 14: return "order_id";
      case 15: return "pip_size";
      case 16: return "request_time_utc";
      case 17: return "requested_volume_lots";
      case 18: return "role";
      case 19: return "session";
      case 20: return "side";
      case 21: return "state";
      case 22: return "symbol";
      case 23: return "volatility_regime";
   }
   return "";
}

bool RavaJournalSetEventField(RavaJournalEvent &event, const string key,
                              const string value)
{
   if(key == "account_mode") event.account_mode = value;
   else if(key == "account_type") event.account_type = value;
   else if(key == "ask") event.ask = value;
   else if(key == "bid") event.bid = value;
   else if(key == "broker") event.broker = value;
   else if(key == "client_tag") event.client_tag = value;
   else if(key == "deal_id") event.deal_id = value;
   else if(key == "deal_time_msc") event.deal_time_msc = value;
   else if(key == "event_id") event.event_id = value;
   else if(key == "event_time_utc") event.event_time_utc = value;
   else if(key == "event_type") event.event_type = value;
   else if(key == "fill_price") event.fill_price = value;
   else if(key == "fill_volume_lots") event.fill_volume_lots = value;
   else if(key == "local_request_id") event.local_request_id = value;
   else if(key == "order_id") event.order_id = value;
   else if(key == "pip_size") event.pip_size = value;
   else if(key == "request_time_utc") event.request_time_utc = value;
   else if(key == "requested_volume_lots") event.requested_volume_lots = value;
   else if(key == "role") event.role = value;
   else if(key == "session") event.session = value;
   else if(key == "side") event.side = value;
   else if(key == "state") event.state = value;
   else if(key == "symbol") event.symbol = value;
   else if(key == "volatility_regime") event.volatility_regime = value;
   else return false;
   return true;
}

// The wire format is intentionally canonical: fixed sorted keys, all string
// values, compact separators, and one numeric schema_version in the envelope.
bool RavaJournalParseEventPayload(const uchar &payload_bytes[],
                                  const int payload_count,
                                  RavaJournalEvent &event,
                                  string &reason)
{
   string payload = CharArrayToString(payload_bytes, 0, payload_count, CP_UTF8);
   if(StringLen(payload) == 0)
   {
      reason = "empty or invalid UTF-8 journal payload";
      return false;
   }

   // Reject lossy UTF-8 decoding by requiring byte-for-byte round trip.
   uchar encoded_again[];
   int encoded_count = StringToCharArray(payload, encoded_again, 0,
                                         StringLen(payload), CP_UTF8);
   if(encoded_count != payload_count || ArraySize(encoded_again) != payload_count)
   {
      reason = "journal payload is not canonical UTF-8";
      return false;
   }
   for(int b = 0; b < payload_count; b++)
   {
      if(encoded_again[b] != payload_bytes[b])
      {
         reason = "journal payload UTF-8 round-trip mismatch";
         return false;
      }
   }

   int position = 0;
   if(StringSubstr(payload, 0, 10) != "{\"event\":{")
   {
      reason = "journal JSON envelope prefix is invalid";
      return false;
   }
   position = 10;

   for(int field_index = 0; field_index < RAVA_JOURNAL_EVENT_FIELD_COUNT;
       field_index++)
   {
      string key = "";
      string value = "";
      if(!RavaJournalReadJsonString(payload, position, key) ||
         key != RavaJournalExpectedKey(field_index))
      {
         reason = "journal event keys are missing, duplicated, or out of order";
         return false;
      }
      if(position >= StringLen(payload) ||
         StringGetCharacter(payload, position++) != 58)
      {
         reason = "journal event key separator is invalid";
         return false;
      }
      if(!RavaJournalReadJsonString(payload, position, value) ||
         !RavaJournalSetEventField(event, key, value))
      {
         reason = "journal event value is invalid";
         return false;
      }
      if(field_index < RAVA_JOURNAL_EVENT_FIELD_COUNT - 1)
      {
         if(position >= StringLen(payload) ||
            StringGetCharacter(payload, position++) != 44)
         {
            reason = "journal event field separator is invalid";
            return false;
         }
      }
   }

   if(position >= StringLen(payload) ||
      StringGetCharacter(payload, position++) != 125 ||
      StringSubstr(payload, position) !=
         ",\"schema_version\":" +
         IntegerToString(RAVA_JOURNAL_SCHEMA_VERSION) + "}")
   {
      reason = "journal schema version or envelope terminator is invalid";
      return false;
   }

   if(!RavaJournalEventContractValid(event))
   {
      reason = "journal event violates the event-specific contract";
      return false;
   }
   return true;
}

bool RavaJournalEventsEqual(const RavaJournalEvent &left,
                            const RavaJournalEvent &right)
{
   string left_json = "";
   string right_json = "";
   if(!RavaJournalBuildCanonicalEvent(left, left_json) ||
      !RavaJournalBuildCanonicalEvent(right, right_json))
      return false;
   return left_json == right_json;
}

bool RavaJournalFindPrepared(const RavaJournalEvent &events[],
                             const int before_index,
                             const string local_request_id,
                             int &prepared_index)
{
   prepared_index = -1;
   for(int i = 0; i < before_index; i++)
   {
      if(events[i].event_type == "REQUEST_PREPARED" &&
         events[i].local_request_id == local_request_id)
      {
         prepared_index = i;
         return true;
      }
   }
   return false;
}

bool RavaJournalFindOrderBinding(const RavaJournalEvent &events[],
                                 const int before_index,
                                 const string local_request_id,
                                 string &order_id)
{
   order_id = "";
   for(int i = 0; i < before_index; i++)
   {
      if((events[i].event_type == "ORDER_BOUND" ||
          events[i].event_type == "ORDER_RECOVERED") &&
         events[i].local_request_id == local_request_id)
      {
         if(order_id != "" && order_id != events[i].order_id)
            return false;
         order_id = events[i].order_id;
      }
   }
   return order_id != "";
}

bool RavaJournalValidateReplay(const RavaJournalReplayResult &result,
                               string &reason)
{
   int count = ArraySize(result.events);
   for(int i = 0; i < count; i++)
   {
      const RavaJournalEvent current = result.events[i];
      if(!RavaJournalEventContractValid(current))
      {
         reason = "event violates canonical event contract";
         return false;
      }

      string current_json = "";
      if(!RavaJournalBuildCanonicalEvent(current, current_json))
      {
         reason = "event cannot be canonically serialized";
         return false;
      }

      bool duplicate_event_id = false;
      for(int prior = 0; prior < i; prior++)
      {
         if(result.events[prior].event_id == current.event_id)
         {
            if(!RavaJournalEventsEqual(result.events[prior], current))
            {
               reason = "conflicting duplicate event_id";
               return false;
            }
            // Exact duplicate event IDs are idempotent and replay only once.
            duplicate_event_id = true;
            break;
         }
      }
      if(duplicate_event_id)
         continue;

      if(current.event_type == "REQUEST_PREPARED")
      {
         for(int prior = 0; prior < i; prior++)
         {
            if(result.events[prior].event_type == "REQUEST_PREPARED" &&
               result.events[prior].local_request_id == current.local_request_id)
            {
               reason = "duplicate local_request_id";
               return false;
            }
         }
         continue;
      }

      int prepared_index = -1;
      if(!RavaJournalFindPrepared(result.events, i,
                                  current.local_request_id, prepared_index))
      {
         reason = "journal event references an unknown or later request";
         return false;
      }

      if(current.event_type == "ORDER_BOUND" ||
         current.event_type == "ORDER_RECOVERED")
      {
         if(current.client_tag != result.events[prepared_index].client_tag)
         {
            reason = "order binding client_tag conflicts with prepared request";
            return false;
         }
         for(int prior = 0; prior < i; prior++)
         {
            if((result.events[prior].event_type == "ORDER_BOUND" ||
                result.events[prior].event_type == "ORDER_RECOVERED") &&
               result.events[prior].order_id == current.order_id &&
               result.events[prior].local_request_id != current.local_request_id)
            {
               reason = "one order_id maps to multiple requests";
               return false;
            }
         }
         continue;
      }

      string bound_order = "";
      if(!RavaJournalFindOrderBinding(result.events, i,
                                      current.local_request_id, bound_order) ||
         bound_order != current.order_id)
      {
         reason = "deal or lifecycle event has no exact prior order binding";
         return false;
      }

      if(current.event_type == "DEAL_RECORDED")
      {
         for(int prior = 0; prior < i; prior++)
         {
            if(result.events[prior].event_type == "DEAL_RECORDED" &&
               result.events[prior].deal_id == current.deal_id)
            {
               reason = "duplicate deal_id";
               return false;
            }
         }
         continue;
      }

      if(current.event_type == "REQUEST_STATE")
      {
         if(current.state != "finalized")
         {
            reason = "unsupported request lifecycle state";
            return false;
         }
         continue;
      }

      reason = "unsupported journal event type";
      return false;
   }
   return true;
}

// Read and validate all complete records. Only a demonstrably incomplete
// final append is tolerated; the caller must not append or arm while it exists.
bool RavaJournalReplay(RavaJournalReplayResult &result,
                       string &reason,
                       const string filename = RAVA_JOURNAL_FILE)
{
   ArrayResize(result.events, 0);
   result.valid_byte_boundary = 0;
   result.incomplete_final_record = false;
   reason = "";

   ResetLastError();
   int handle = FileOpen(filename, FILE_READ | FILE_BIN | FILE_SHARE_READ);
   if(handle == INVALID_HANDLE)
   {
      if(!FileIsExist(filename))
         return true;
      reason = "journal exists but cannot be opened for reading";
      return false;
   }

   ulong file_size = FileSize(handle);
   if(file_size > 2147483000)
   {
      FileClose(handle);
      reason = "journal exceeds supported reader size";
      return false;
   }

   uchar raw[];
   int expected_size = (int)file_size;
   if(ArrayResize(raw, expected_size) != expected_size)
   {
      FileClose(handle);
      reason = "could not allocate journal read buffer";
      return false;
   }
   uint read_count = 0;
   if(expected_size > 0)
      read_count = FileReadArray(handle, raw, 0, (uint)expected_size);
   FileClose(handle);
   if(read_count != (uint)expected_size)
   {
      reason = "journal read was incomplete";
      return false;
   }

   int offset = 0;
   while(offset < expected_size)
   {
      int remaining = expected_size - offset;
      if(remaining < RAVA_JOURNAL_FRAME_HEADER_SIZE)
      {
         result.incomplete_final_record = true;
         break;
      }

      int payload_length = 0;
      if(!RavaJournalParseHexLength(raw, offset, payload_length) ||
         raw[offset + 8] != 58 || raw[offset + 73] != 58)
      {
         reason = "corrupt journal record header";
         return false;
      }

      string expected_digest = "";
      for(int h = 0; h < 64; h++)
      {
         uchar ch = raw[offset + 9 + h];
         if(!((ch >= 48 && ch <= 57) || (ch >= 97 && ch <= 102)))
         {
            reason = "corrupt journal checksum header";
            return false;
         }
         expected_digest += CharToString((uchar)ch);
      }

      int payload_start = offset + RAVA_JOURNAL_FRAME_HEADER_SIZE;
      long payload_end_long = (long)payload_start + (long)payload_length;
      if(payload_end_long >= expected_size)
      {
         result.incomplete_final_record = true;
         break;
      }
      int payload_end = (int)payload_end_long;
      if(raw[payload_end] != 10)
      {
         reason = "corrupt journal record terminator";
         return false;
      }

      uchar payload_bytes[];
      if(ArrayResize(payload_bytes, payload_length) != payload_length)
      {
         reason = "could not allocate journal payload buffer";
         return false;
      }
      for(int p = 0; p < payload_length; p++)
         payload_bytes[p] = raw[payload_start + p];

      uchar empty_key[];
      uchar digest_bytes[];
      int digest_count = CryptEncode(CRYPT_HASH_SHA256, payload_bytes,
                                     empty_key, digest_bytes);
      string actual_digest = "";
      if(digest_count != 32 || !RavaBytesToLowerHex(digest_bytes, actual_digest) ||
         actual_digest != expected_digest)
      {
         reason = "journal checksum mismatch; corrupt record";
         return false;
      }

      RavaJournalEvent event;
      string payload_reason = "";
      if(!RavaJournalParseEventPayload(payload_bytes, payload_length,
                                       event, payload_reason))
      {
         reason = payload_reason;
         return false;
      }

      int next_count = ArraySize(result.events) + 1;
      if(ArrayResize(result.events, next_count) != next_count)
      {
         reason = "could not grow journal event array";
         return false;
      }
      result.events[next_count - 1] = event;
      offset = payload_end + 1;
      result.valid_byte_boundary = offset;
   }

   if(!RavaJournalValidateReplay(result, reason))
      return false;
   return true;
}

#endif // RAVA_JOURNAL_RECOVERY_MQH
