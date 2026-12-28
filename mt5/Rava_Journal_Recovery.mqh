//+------------------------------------------------------------------+
//| Native, read-only MT5 execution journal replay                    |
//| Strictly reads the Python-compatible framed UTF-8 journal.        |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_RECOVERY_MQH
#define RAVA_JOURNAL_RECOVERY_MQH

#include "Rava_Journal_Event.mqh"
#include "Rava_Journal_Wire.mqh"

#define RAVA_JOURNAL_FRAME_HEADER_SIZE 74
#define RAVA_JOURNAL_EVENT_FIELD_COUNT_V1 24
#define RAVA_JOURNAL_EVENT_FIELD_COUNT_V2 28
#define RAVA_JOURNAL_EVENT_FIELD_COUNT_V3 33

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

string RavaJournalExpectedKey(const int index,
                               const int schema_version)
{
   if(schema_version == 1)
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

   if(schema_version == 2)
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
         case 7: return "deal_server_utc_offset_seconds";
         case 8: return "deal_time_msc";
         case 9: return "deal_time_utc";
         case 10: return "deal_time_utc_status";
         case 11: return "event_id";
         case 12: return "event_time_utc";
         case 13: return "event_type";
         case 14: return "fill_price";
         case 15: return "fill_volume_lots";
         case 16: return "local_request_id";
         case 17: return "order_id";
         case 18: return "pip_size";
         case 19: return "request_time_utc";
         case 20: return "requested_volume_lots";
         case 21: return "role";
         case 22: return "server_utc_offset_seconds";
         case 23: return "session";
         case 24: return "side";
         case 25: return "state";
         case 26: return "symbol";
         case 27: return "volatility_regime";
      }
   }
   if(schema_version == 3)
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
         case 7: return "deal_reason";
         case 8: return "deal_reason_code";
         case 9: return "deal_server_utc_offset_seconds";
         case 10: return "deal_time_msc";
         case 11: return "deal_time_utc";
         case 12: return "deal_time_utc_status";
         case 13: return "event_id";
         case 14: return "event_time_utc";
         case 15: return "event_type";
         case 16: return "exit_local_request_id";
         case 17: return "fill_price";
         case 18: return "fill_volume_lots";
         case 19: return "local_request_id";
         case 20: return "order_id";
         case 21: return "parent_local_request_id";
         case 22: return "pip_size";
         case 23: return "position_id";
         case 24: return "request_time_utc";
         case 25: return "requested_volume_lots";
         case 26: return "role";
         case 27: return "server_utc_offset_seconds";
         case 28: return "session";
         case 29: return "side";
         case 30: return "state";
         case 31: return "symbol";
         case 32: return "volatility_regime";
      }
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
   else if(key == "deal_reason") event.deal_reason = value;
   else if(key == "deal_reason_code") event.deal_reason_code = value;
   else if(key == "deal_server_utc_offset_seconds") event.deal_server_utc_offset_seconds = value;
   else if(key == "deal_time_msc") event.deal_time_msc = value;
   else if(key == "deal_time_utc") event.deal_time_utc = value;
   else if(key == "deal_time_utc_status") event.deal_time_utc_status = value;
   else if(key == "event_id") event.event_id = value;
   else if(key == "event_time_utc") event.event_time_utc = value;
   else if(key == "event_type") event.event_type = value;
   else if(key == "exit_local_request_id") event.exit_local_request_id = value;
   else if(key == "fill_price") event.fill_price = value;
   else if(key == "fill_volume_lots") event.fill_volume_lots = value;
   else if(key == "local_request_id") event.local_request_id = value;
   else if(key == "order_id") event.order_id = value;
   else if(key == "parent_local_request_id") event.parent_local_request_id = value;
   else if(key == "pip_size") event.pip_size = value;
   else if(key == "position_id") event.position_id = value;
   else if(key == "request_time_utc") event.request_time_utc = value;
   else if(key == "requested_volume_lots") event.requested_volume_lots = value;
   else if(key == "role") event.role = value;
   else if(key == "server_utc_offset_seconds") event.server_utc_offset_seconds = value;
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

   string suffix_v1 = ",\"schema_version\":1}";
   string suffix_v2 = ",\"schema_version\":2}";
   string suffix_v3 = ",\"schema_version\":3}";
   int payload_length = StringLen(payload);
   int schema_version = 0;
   int field_count = 0;
   if(payload_length >= StringLen(suffix_v1) &&
      StringSubstr(payload, payload_length - StringLen(suffix_v1)) == suffix_v1)
   {
      schema_version = 1;
      field_count = RAVA_JOURNAL_EVENT_FIELD_COUNT_V1;
   }
   else if(payload_length >= StringLen(suffix_v2) &&
           StringSubstr(payload, payload_length - StringLen(suffix_v2)) == suffix_v2)
   {
      schema_version = 2;
      field_count = RAVA_JOURNAL_EVENT_FIELD_COUNT_V2;
   }
   else if(payload_length >= StringLen(suffix_v3) &&
           StringSubstr(payload, payload_length - StringLen(suffix_v3)) == suffix_v3)
   {
      schema_version = 3;
      field_count = RAVA_JOURNAL_EVENT_FIELD_COUNT_V3;
   }
   else
   {
      reason = "unsupported journal schema version or envelope terminator";
      return false;
   }

   ZeroMemory(event);
   event.schema_version = schema_version;
   int position = 0;
   if(StringSubstr(payload, 0, 10) != "{\"event\":{")
   {
      reason = "journal JSON envelope prefix is invalid";
      return false;
   }
   position = 10;

   for(int field_index = 0; field_index < field_count; field_index++)
   {
      string key = "";
      string value = "";
      if(!RavaJournalReadJsonString(payload, position, key) ||
         key != RavaJournalExpectedKey(field_index, schema_version))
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
      if(field_index < field_count - 1)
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
         (schema_version == 1 ? suffix_v1 :
          (schema_version == 2 ? suffix_v2 : suffix_v3)))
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
         if(current.schema_version == 3 && current.role == "timed_exit")
         {
            int parent_index = -1;
            if(!RavaJournalFindPrepared(result.events, i,
                                        current.parent_local_request_id,
                                        parent_index) ||
               result.events[parent_index].role != "entry")
            {
               reason = "timed exit request has no exact prior parent entry request";
               return false;
            }
            string expected_timed_exit_side =
               (result.events[parent_index].side == "buy" ? "sell" : "buy");
            if(current.side != expected_timed_exit_side)
            {
               reason = "timed exit request side conflicts with parent entry direction";
               return false;
            }
            bool position_found = false;
            for(int prior = 0; prior < i; prior++)
            {
               const RavaJournalEvent prior_event = result.events[prior];
               if(prior_event.event_type == "DEAL_RECORDED" &&
                  prior_event.position_id == current.position_id)
               {
                  if(prior_event.local_request_id != current.parent_local_request_id)
                  {
                     reason = "timed exit position identifier belongs to another entry request";
                     return false;
                  }
                  position_found = true;
               }
            }
            if(!position_found)
            {
               reason = "timed exit request position has no prior entry deal lineage";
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

      if(current.event_type == "POSITION_EXIT_RECORDED")
      {
         if(current.schema_version != 3 ||
            result.events[prepared_index].role != "entry")
         {
            reason = "position exit must reference a schema-v3 parent entry request";
            return false;
         }
         double entry_volume = 0.0;
         double prior_exit_volume = 0.0;
         bool matching_entry_found = false;
         string expected_exit_side =
            (result.events[prepared_index].side == "buy" ? "sell" : "buy");
         if(current.side != expected_exit_side)
         {
            reason = "position exit deal side is not opposite the parent entry";
            return false;
         }
         for(int prior = 0; prior < i; prior++)
         {
            const RavaJournalEvent prior_event = result.events[prior];
            if((prior_event.event_type == "DEAL_RECORDED" ||
                prior_event.event_type == "POSITION_EXIT_RECORDED") &&
               prior_event.deal_id == current.deal_id)
            {
               reason = "duplicate deal_id across entry and exit events";
               return false;
            }
            if(prior_event.event_type == "DEAL_RECORDED" &&
               prior_event.position_id == current.position_id)
            {
               if(prior_event.local_request_id != current.local_request_id)
               {
                  reason = "position identifier maps to multiple parent entry requests";
                  return false;
               }
               double volume = StringToDouble(prior_event.fill_volume_lots);
               if(!MathIsValidNumber(volume) || volume <= 0.0)
               {
                  reason = "entry deal has invalid position volume";
                  return false;
               }
               entry_volume += volume;
               matching_entry_found = true;
            }
            if(prior_event.event_type == "POSITION_EXIT_RECORDED" &&
               prior_event.position_id == current.position_id)
            {
               double volume = StringToDouble(prior_event.fill_volume_lots);
               if(!MathIsValidNumber(volume) || volume <= 0.0)
               {
                  reason = "prior position exit has invalid volume";
                  return false;
               }
               prior_exit_volume += volume;
            }
         }
         if(!matching_entry_found)
         {
            reason = "position exit has no prior entry deal with matching position_id";
            return false;
         }
         string parent_entry_order = "";
         if(!RavaJournalFindOrderBinding(result.events, i,
                                         current.local_request_id,
                                         parent_entry_order) ||
            parent_entry_order == "" ||
            current.order_id == parent_entry_order)
         {
            reason = "position exit must use a distinct broker order ticket from its parent entry";
            return false;
         }
         double exit_volume = StringToDouble(current.fill_volume_lots);
         if(!MathIsValidNumber(exit_volume) || exit_volume <= 0.0 ||
            prior_exit_volume + exit_volume > entry_volume + 0.00000001)
         {
            reason = "aggregate position exit volume exceeds established entry volume";
            return false;
         }

         for(int prior = 0; prior < i; prior++)
         {
            if((result.events[prior].event_type == "ORDER_BOUND" ||
                result.events[prior].event_type == "ORDER_RECOVERED") &&
               result.events[prior].order_id == current.order_id &&
               result.events[prior].local_request_id != current.exit_local_request_id)
            {
               reason = "position exit order ticket conflicts with another prepared request binding";
               return false;
            }
         }

         if(current.exit_local_request_id != "")
         {
            int exit_request_index = -1;
            if(!RavaJournalFindPrepared(result.events, i,
                                        current.exit_local_request_id,
                                        exit_request_index))
            {
               reason = "exit_local_request_id has no prior prepared exit request";
               return false;
            }
            const RavaJournalEvent exit_request = result.events[exit_request_index];
            string exact_exit_order = "";
            if(exit_request.role != "timed_exit" ||
               exit_request.position_id != current.position_id ||
               exit_request.parent_local_request_id != current.local_request_id ||
               exit_request.side != current.side ||
               !RavaJournalFindOrderBinding(result.events, i,
                                            current.exit_local_request_id,
                                            exact_exit_order) ||
               exact_exit_order != current.order_id)
            {
               reason = "timed exit request does not match exact parent position and order ticket";
               return false;
            }
         }

         for(int prior = 0; prior < i; prior++)
         {
            if(result.events[prior].event_type == "POSITION_EXIT_RECORDED" &&
               result.events[prior].order_id == current.order_id &&
               result.events[prior].position_id != current.position_id)
            {
               reason = "one exit order ticket maps to multiple positions";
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
         if(result.events[prepared_index].role == "entry")
         {
            for(int prior = 0; prior < i; prior++)
            {
               const RavaJournalEvent prior_entry = result.events[prior];
               if(prior_entry.event_type == "DEAL_RECORDED" &&
                  prior_entry.local_request_id == current.local_request_id &&
                  ((current.schema_version == 3 && prior_entry.schema_version < 3) ||
                   (current.schema_version < 3 && prior_entry.schema_version == 3)))
               {
                  reason = "mixed legacy entry fill for one request has no durable position lineage";
                  return false;
               }
            }
         }
         for(int prior = 0; prior < i; prior++)
         {
            if((result.events[prior].event_type == "DEAL_RECORDED" ||
                result.events[prior].event_type == "POSITION_EXIT_RECORDED") &&
               result.events[prior].deal_id == current.deal_id)
            {
               reason = "duplicate deal_id across entry and exit events";
               return false;
            }
            if(current.schema_version == 3 &&
               result.events[prior].event_type == "DEAL_RECORDED" &&
               result.events[prior].position_id == current.position_id &&
               result.events[prior].local_request_id != current.local_request_id)
            {
               reason = "position identifier maps to multiple parent entry requests";
               return false;
            }
            if(current.schema_version == 3 &&
               result.events[prior].event_type == "DEAL_RECORDED" &&
               result.events[prior].local_request_id == current.local_request_id &&
               result.events[prior].position_id != current.position_id)
            {
               reason = "one entry request maps to multiple position identifiers";
               return false;
            }
         }
         if(current.schema_version == 3 &&
            result.events[prepared_index].role != "entry")
         {
            reason = "schema-v3 entry deal must reference an entry request";
            return false;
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



// Normalized broker evidence. Active orders are kept separate from historical
// orders; a deal remains an individual execution, including partial fills.
struct RavaBrokerOrder
{
   ulong ticket;
   string comment;
   string symbol;
   long order_type;
   double initial_volume;
   double current_volume;
   long order_state;
   long magic_number;
   bool is_active;
};

struct RavaBrokerDeal
{
   ulong ticket;
   ulong order_ticket;
   string symbol;
   long deal_type;
   long entry_type;
   long position_id;
   long reason_code;
   double volume;
   double price;
   long time_msc;
   long magic_number;
};

class RavaBrokerSnapshot
{
public:
   RavaBrokerOrder active_orders[];
   RavaBrokerOrder historical_orders[];
   RavaBrokerDeal historical_deals[];
};

void RavaBrokerSnapshotReset(RavaBrokerSnapshot &snapshot)
{
   ArrayResize(snapshot.active_orders, 0);
   ArrayResize(snapshot.historical_orders, 0);
   ArrayResize(snapshot.historical_deals, 0);
}

bool RavaBrokerAppendOrder(RavaBrokerOrder &target[],
                           const RavaBrokerOrder &item)
{
   int count = ArraySize(target);
   if(ArrayResize(target, count + 1) != count + 1)
      return false;
   target[count] = item;
   return true;
}

bool RavaBrokerAppendDeal(RavaBrokerDeal &target[],
                          const RavaBrokerDeal &item)
{
   int count = ArraySize(target);
   if(ArrayResize(target, count + 1) != count + 1)
      return false;
   target[count] = item;
   return true;
}

bool RavaReadActiveBrokerOrder(const ulong ticket,
                               RavaBrokerOrder &item,
                               string &reason)
{
   if(ticket == 0)
   {
      reason = "zero ticket returned while enumerating active orders";
      return false;
   }

   string comment = "";
   string symbol = "";
   long order_type = -1;
   long order_state = -1;
   long magic_number = -1;
   double initial_volume = 0.0;
   double current_volume = 0.0;

   if(!OrderGetString(ORDER_COMMENT, comment) ||
      !OrderGetString(ORDER_SYMBOL, symbol) ||
      !OrderGetInteger(ORDER_TYPE, order_type) ||
      !OrderGetInteger(ORDER_STATE, order_state) ||
      !OrderGetInteger(ORDER_MAGIC, magic_number) ||
      !OrderGetDouble(ORDER_VOLUME_INITIAL, initial_volume) ||
      !OrderGetDouble(ORDER_VOLUME_CURRENT, current_volume))
   {
      reason = "active order property read failed";
      return false;
   }

   if(symbol == "" || !MathIsValidNumber(initial_volume) ||
      !MathIsValidNumber(current_volume) || initial_volume <= 0.0 ||
      current_volume < 0.0)
   {
      reason = "active order contains invalid normalized properties";
      return false;
   }

   item.ticket = ticket;
   item.comment = comment;
   item.symbol = symbol;
   item.order_type = order_type;
   item.initial_volume = initial_volume;
   item.current_volume = current_volume;
   item.order_state = order_state;
   item.magic_number = magic_number;
   item.is_active = true;
   return true;
}

bool RavaReadHistoricalBrokerOrder(const ulong ticket,
                                   RavaBrokerOrder &item,
                                   string &reason)
{
   if(ticket == 0)
   {
      reason = "zero ticket returned while enumerating historical orders";
      return false;
   }

   string comment = "";
   string symbol = "";
   long order_type = -1;
   long order_state = -1;
   long magic_number = -1;
   double initial_volume = 0.0;
   double current_volume = 0.0;

   if(!HistoryOrderGetString(ticket, ORDER_COMMENT, comment) ||
      !HistoryOrderGetString(ticket, ORDER_SYMBOL, symbol) ||
      !HistoryOrderGetInteger(ticket, ORDER_TYPE, order_type) ||
      !HistoryOrderGetInteger(ticket, ORDER_STATE, order_state) ||
      !HistoryOrderGetInteger(ticket, ORDER_MAGIC, magic_number) ||
      !HistoryOrderGetDouble(ticket, ORDER_VOLUME_INITIAL, initial_volume) ||
      !HistoryOrderGetDouble(ticket, ORDER_VOLUME_CURRENT, current_volume))
   {
      reason = "historical order property read failed";
      return false;
   }

   if(symbol == "" || !MathIsValidNumber(initial_volume) ||
      !MathIsValidNumber(current_volume) || initial_volume <= 0.0 ||
      current_volume < 0.0)
   {
      reason = "historical order contains invalid normalized properties";
      return false;
   }

   item.ticket = ticket;
   item.comment = comment;
   item.symbol = symbol;
   item.order_type = order_type;
   item.initial_volume = initial_volume;
   item.current_volume = current_volume;
   item.order_state = order_state;
   item.magic_number = magic_number;
   item.is_active = false;
   return true;
}

bool RavaReadHistoricalBrokerDeal(const ulong ticket,
                                  RavaBrokerDeal &item,
                                  bool &is_trade_execution,
                                  string &reason)
{
   is_trade_execution = false;
   if(ticket == 0)
   {
      reason = "zero ticket returned while enumerating historical deals";
      return false;
   }

   long deal_type = -1;
   long entry_type = -1;
   if(!HistoryDealGetInteger(ticket, DEAL_TYPE, deal_type) ||
      !HistoryDealGetInteger(ticket, DEAL_ENTRY, entry_type))
   {
      reason = "historical deal type/entry property read failed";
      return false;
   }

   // Balance, commission, credit and other non-trade ledger entries do not
   // represent executable fills and have no request/order correlation.
   if(deal_type != DEAL_TYPE_BUY && deal_type != DEAL_TYPE_SELL)
      return true;

   long order_ticket_value = 0;
   long magic_number = -1;
   long time_msc = -1;
   long position_id = 0;
   long reason_code = -1;
   string symbol = "";
   double volume = 0.0;
   double price = 0.0;

   if(!HistoryDealGetInteger(ticket, DEAL_ORDER, order_ticket_value) ||
      !HistoryDealGetInteger(ticket, DEAL_MAGIC, magic_number) ||
      !HistoryDealGetInteger(ticket, DEAL_TIME_MSC, time_msc) ||
      !HistoryDealGetInteger(ticket, DEAL_POSITION_ID, position_id) ||
      !HistoryDealGetInteger(ticket, DEAL_REASON, reason_code) ||
      !HistoryDealGetString(ticket, DEAL_SYMBOL, symbol) ||
      !HistoryDealGetDouble(ticket, DEAL_VOLUME, volume) ||
      !HistoryDealGetDouble(ticket, DEAL_PRICE, price))
   {
      reason = "historical deal property read failed";
      return false;
   }

   if(order_ticket_value <= 0 || position_id <= 0 || reason_code < 0 ||
      symbol == "" || time_msc < 0 ||
      !MathIsValidNumber(volume) || !MathIsValidNumber(price) ||
      volume <= 0.0 || price <= 0.0)
   {
      reason = "historical deal contains invalid normalized properties";
      return false;
   }

   item.ticket = ticket;
   item.order_ticket = (ulong)order_ticket_value;
   item.symbol = symbol;
   item.deal_type = deal_type;
   item.entry_type = entry_type;
   item.position_id = position_id;
   item.reason_code = reason_code;
   item.volume = volume;
   item.price = price;
   item.time_msc = time_msc;
   item.magic_number = magic_number;
   is_trade_execution = true;
   return true;
}

// Capture the broker's currently available evidence without changing it.
// HistorySelect success is not proof of lifetime-complete broker retention;
// exact reconciliation must still halt if a prepared request has no match.
bool RavaCollectBrokerHistory(RavaBrokerSnapshot &snapshot,
                              string &reason)
{
   RavaBrokerSnapshotReset(snapshot);
   reason = "";

   ResetLastError();
   if(!HistorySelect(0, TimeCurrent()))
   {
      reason = "HistorySelect(0, TimeCurrent()) failed; broker history unavailable";
      return false;
   }

   int active_total = OrdersTotal();
   for(int i = 0; i < active_total; i++)
   {
      // OrderGetTicket selects this active order for the property getters.
      ulong ticket = OrderGetTicket(i);
      RavaBrokerOrder item;
      if(!RavaReadActiveBrokerOrder(ticket, item, reason) ||
         !RavaBrokerAppendOrder(snapshot.active_orders, item))
      {
         if(reason == "")
            reason = "could not append normalized active order";
         RavaBrokerSnapshotReset(snapshot);
         return false;
      }
   }

   int historical_order_total = HistoryOrdersTotal();
   for(int i = 0; i < historical_order_total; i++)
   {
      // Use ticket-based getters; do not call HistoryOrderSelect here because
      // it would replace the selected global history list being enumerated.
      ulong ticket = HistoryOrderGetTicket(i);
      RavaBrokerOrder item;
      if(!RavaReadHistoricalBrokerOrder(ticket, item, reason) ||
         !RavaBrokerAppendOrder(snapshot.historical_orders, item))
      {
         if(reason == "")
            reason = "could not append normalized historical order";
         RavaBrokerSnapshotReset(snapshot);
         return false;
      }
   }

   int historical_deal_total = HistoryDealsTotal();
   for(int i = 0; i < historical_deal_total; i++)
   {
      // Likewise, avoid HistoryDealSelect while iterating the selected list.
      ulong ticket = HistoryDealGetTicket(i);
      RavaBrokerDeal item;
      bool is_trade_execution = false;
      if(!RavaReadHistoricalBrokerDeal(ticket, item,
                                       is_trade_execution, reason))
      {
         RavaBrokerSnapshotReset(snapshot);
         return false;
      }
      if(is_trade_execution &&
         !RavaBrokerAppendDeal(snapshot.historical_deals, item))
      {
         reason = "could not append normalized historical deal";
         RavaBrokerSnapshotReset(snapshot);
         return false;
      }
   }

   return true;
}


#define RAVA_NATIVE_RECOVERY_OK 0
#define RAVA_NATIVE_RECOVERY_UNRESOLVED 1
#define RAVA_NATIVE_RECOVERY_AMBIGUOUS 2
#define RAVA_NATIVE_RECOVERY_CONFLICT 3
#define RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH 4

struct RavaNativeRecoveryState
{
   int status;
   int unresolved_requests;
   int recovered_orders;
   int recovered_deals;
   int active_orders;
   bool timed_close_submitted;
   ulong timed_close_order_id;
   string reason;
};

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
   long position_id;
   string parent_local_request_id;
};

struct RavaRecoveryResult
{
   RavaRecoveredQuoteSnapshot snapshots[];
   bool timed_close_submitted;
   ulong timed_close_order_id;
   int entry_request_count;
   string last_entry_request_time_utc;
};

string RavaNativeOrderSide(const long order_type)
{
   if(order_type == ORDER_TYPE_BUY) return "buy";
   if(order_type == ORDER_TYPE_SELL) return "sell";
   return "";
}

string RavaRecoveryObservationUtc()
{
   datetime observed_utc = TimeGMT();
   if(observed_utc <= 0)
      return "";
   string timestamp = TimeToString(observed_utc, TIME_DATE | TIME_SECONDS);
   StringReplace(timestamp, ".", "-");
   StringReplace(timestamp, " ", "T");
   return timestamp + "Z";
}

string RavaNativeDealSide(const long deal_type)
{
   if(deal_type == DEAL_TYPE_BUY) return "buy";
   if(deal_type == DEAL_TYPE_SELL) return "sell";
   return "";
}

string RavaNativeDealReasonToken(const long reason_code)
{
   if(reason_code == DEAL_REASON_SL) return "sl";
   if(reason_code == DEAL_REASON_TP) return "tp";
   if(reason_code == DEAL_REASON_CLIENT) return "client";
   if(reason_code == DEAL_REASON_MOBILE) return "mobile";
   if(reason_code == DEAL_REASON_WEB) return "web";
   if(reason_code == DEAL_REASON_EXPERT) return "expert";
   if(reason_code == DEAL_REASON_SO) return "stop_out";
   if(reason_code == DEAL_REASON_ROLLOVER) return "rollover";
   if(reason_code == DEAL_REASON_VMARGIN) return "variation_margin";
   if(reason_code == DEAL_REASON_SPLIT) return "split";
   return "other";
}

bool RavaNativeFindOrderEvent(const RavaJournalReplayResult &replay,
                              const string local_request_id,
                              string &order_id)
{
   order_id = "";
   for(int i = 0; i < ArraySize(replay.events); i++)
   {
      if((replay.events[i].event_type == "ORDER_BOUND" ||
          replay.events[i].event_type == "ORDER_RECOVERED") &&
         replay.events[i].local_request_id == local_request_id)
      {
         if(order_id != "" && order_id != replay.events[i].order_id)
            return false;
         order_id = replay.events[i].order_id;
      }
   }
   return true;
}

// Rebuild in-memory quote/correlation records only from validated requests
// with one exact prior ORDER_BOUND/ORDER_RECOVERED mapping.
bool RavaNativeBuildRuntimeState(const RavaJournalReplayResult &journal,
                                 const RavaNativeRecoveryState &state,
                                 RavaRecoveryResult &result)
{
   ArrayResize(result.snapshots, 0);
   result.timed_close_submitted = state.timed_close_submitted;
   result.timed_close_order_id = state.timed_close_order_id;
   result.entry_request_count = 0;
   result.last_entry_request_time_utc = "";
   bool matched_timed_exit = false;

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
      item.position_id = 0;
      item.parent_local_request_id = prepared.parent_local_request_id;
      if(prepared.role == "entry")
      {
         for(int deal_index = 0; deal_index < ArraySize(journal.events); deal_index++)
         {
            const RavaJournalEvent entry_deal = journal.events[deal_index];
            if(entry_deal.event_type != "DEAL_RECORDED" ||
               entry_deal.local_request_id != prepared.local_request_id ||
               entry_deal.schema_version != 3)
               continue;
            long observed_position = StringToInteger(entry_deal.position_id);
            if(observed_position <= 0 ||
               (item.position_id != 0 && item.position_id != observed_position))
               return false;
            item.position_id = observed_position;
         }
      }
      else if(prepared.role == "timed_exit")
      {
         item.position_id = StringToInteger(prepared.position_id);
         int parent_index = -1;
         if(item.position_id <= 0 ||
            !RavaJournalFindPrepared(journal.events, i,
                                     prepared.parent_local_request_id,
                                     parent_index) ||
            journal.events[parent_index].role != "entry")
            return false;
         bool parent_position_found = false;
         for(int deal_index = 0; deal_index < ArraySize(journal.events); deal_index++)
         {
            const RavaJournalEvent entry_deal = journal.events[deal_index];
            if(entry_deal.event_type == "DEAL_RECORDED" &&
               entry_deal.local_request_id == prepared.parent_local_request_id &&
               entry_deal.position_id == prepared.position_id)
               parent_position_found = true;
         }
         if(!parent_position_found)
            return false;
      }
      if(item.order_id == 0)
         return false;

      int count = ArraySize(result.snapshots);
      if(ArrayResize(result.snapshots, count + 1) != count + 1)
         return false;
      result.snapshots[count] = item;

      if(prepared.role == "entry")
      {
         result.entry_request_count++;
         // Journal order is append order; retain the latest prepared entry.
         result.last_entry_request_time_utc = prepared.request_time_utc;
      }
      if(prepared.role == "timed_exit" && result.timed_close_submitted &&
         item.order_id == result.timed_close_order_id)
         matched_timed_exit = true;
   }

   if(result.timed_close_submitted &&
      (result.timed_close_order_id == 0 || !matched_timed_exit))
      return false;
   return true;
}

bool RavaNativeHasDeal(const RavaJournalReplayResult &replay,
                       const string deal_id,
                       RavaJournalEvent &existing)
{
   for(int i = 0; i < ArraySize(replay.events); i++)
   {
      if(replay.events[i].event_type == "DEAL_RECORDED" &&
         replay.events[i].deal_id == deal_id)
      {
         existing = replay.events[i];
         return true;
      }
   }
   return false;
}

bool RavaNativeHasPositionExit(const RavaJournalReplayResult &replay,
                               const string deal_id,
                               RavaJournalEvent &existing)
{
   for(int i = 0; i < ArraySize(replay.events); i++)
   {
      if(replay.events[i].event_type == "POSITION_EXIT_RECORDED" &&
         replay.events[i].deal_id == deal_id)
      {
         existing = replay.events[i];
         return true;
      }
   }
   return false;
}

bool RavaNativeAppendEvent(RavaJournalEvent &event, string &reason)
{
   string json = "";
   if(!RavaJournalBuildCanonicalEvent(event, json))
   {
      reason = "native recovery generated an invalid journal event";
      return false;
   }
   if(!RavaJournalAppendCanonicalEvent(json))
   {
      reason = "native recovery could not append recovered journal event";
      return false;
   }
   return true;
}

bool RavaNativeValidateOwnedDealClaims(
   const RavaBrokerSnapshot &snapshot,
   const long expected_magic,
   const string &claimed_order_tickets[],
   const string &claimed_entry_order_tickets[],
   string &reason)
{
   for(int i = 0; i < ArraySize(snapshot.historical_deals); i++)
   {
      const RavaBrokerDeal deal = snapshot.historical_deals[i];
      if(deal.magic_number != expected_magic || deal.symbol != "XAUUSD")
         continue;

      bool claimed = false;
      for(int j = 0; j < ArraySize(claimed_order_tickets); j++)
      {
         if(claimed_order_tickets[j] == (string)deal.order_ticket)
         {
            claimed = true;
            break;
         }
      }
      if(!claimed && deal.entry_type == DEAL_ENTRY_OUT)
      {
         for(int j = 0; j < ArraySize(snapshot.historical_deals); j++)
         {
            const RavaBrokerDeal entry = snapshot.historical_deals[j];
            if(entry.entry_type != DEAL_ENTRY_IN ||
               entry.position_id != deal.position_id ||
               entry.symbol != "XAUUSD" ||
               entry.magic_number != expected_magic)
               continue;
            for(int k = 0; k < ArraySize(claimed_entry_order_tickets); k++)
            {
               if(claimed_entry_order_tickets[k] == (string)entry.order_ticket)
               {
                  claimed = true;
                  break;
               }
            }
            if(claimed)
               break;
         }
      }
      if(!claimed)
      {
         reason = "owned XAUUSD deal has no exact prepared-request or position-lineage claim";
         return false;
      }
   }
   return true;
}

// Reconcile only exact broker evidence. No time/price/volume fuzzy matching is
// used for identity. Active orders remain distinct from historical orders.
// This routine never sends, modifies, or closes a trading order.
bool RavaReconcileBrokerSnapshot(const RavaJournalReplayResult &replay,
                                 const RavaBrokerSnapshot &snapshot,
                                 const long expected_magic,
                                 RavaNativeRecoveryState &state)
{
   state.status = RAVA_NATIVE_RECOVERY_OK;
   state.unresolved_requests = 0;
   state.recovered_orders = 0;
   state.recovered_deals = 0;
   state.active_orders = ArraySize(snapshot.active_orders);
   state.timed_close_submitted = false;
   state.timed_close_order_id = 0;
   state.reason = "";

   if(replay.incomplete_final_record)
   {
      state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
      state.reason = "journal has an incomplete final append; recovery must not append behind it";
      return false;
   }

   string claimed_order_tickets[];
   string claimed_entry_order_tickets[];
   string claimed_entry_local_ids[];
   string claimed_timed_exit_order_tickets[];
   string claimed_timed_exit_local_ids[];
   string claimed_timed_exit_position_ids[];
   for(int request_index = 0;
       request_index < ArraySize(replay.events); request_index++)
   {
      const RavaJournalEvent prepared = replay.events[request_index];
      if(prepared.event_type != "REQUEST_PREPARED")
         continue;
      if(prepared.role == "timed_exit" && prepared.schema_version != 3)
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "legacy timed-exit request has no durable position lineage; recovery refuses to infer it";
         return false;
      }

      string known_order_id = "";
      if(!RavaNativeFindOrderEvent(replay, prepared.local_request_id,
                                   known_order_id))
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "one local request has conflicting bound order tickets";
         return false;
      }

      int candidate_count = 0;
      RavaBrokerOrder candidate;
      for(int i = 0; i < ArraySize(snapshot.active_orders); i++)
      {
         bool match = (known_order_id != "" ?
            (string)snapshot.active_orders[i].ticket == known_order_id :
            snapshot.active_orders[i].comment == prepared.client_tag);
         if(match)
         {
            candidate = snapshot.active_orders[i];
            candidate_count++;
         }
      }
      for(int i = 0; i < ArraySize(snapshot.historical_orders); i++)
      {
         bool match = (known_order_id != "" ?
            (string)snapshot.historical_orders[i].ticket == known_order_id :
            snapshot.historical_orders[i].comment == prepared.client_tag);
         if(match)
         {
            candidate = snapshot.historical_orders[i];
            candidate_count++;
         }
      }

      if(candidate_count == 0)
      {
         state.unresolved_requests++;
         state.status = RAVA_NATIVE_RECOVERY_UNRESOLVED;
         state.reason = "prepared request has no exact broker order match";
         continue;
      }
      if(candidate_count != 1)
      {
         state.status = RAVA_NATIVE_RECOVERY_AMBIGUOUS;
         state.reason = "ambiguous multiple exact order candidates for client_tag";
         return false;
      }

      string ticket = (string)candidate.ticket;
      for(int claimed = 0; claimed < ArraySize(claimed_order_tickets); claimed++)
      {
         if(claimed_order_tickets[claimed] == ticket)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "one broker order ticket matched multiple prepared requests";
            return false;
         }
      }
      int claimed_count = ArraySize(claimed_order_tickets);
      if(ArrayResize(claimed_order_tickets, claimed_count + 1) != claimed_count + 1)
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "could not track exact broker order claims";
         return false;
      }
      claimed_order_tickets[claimed_count] = ticket;
      if(prepared.role == "entry")
      {
         int entry_count = ArraySize(claimed_entry_order_tickets);
         if(ArrayResize(claimed_entry_order_tickets, entry_count + 1) != entry_count + 1 ||
            ArrayResize(claimed_entry_local_ids, entry_count + 1) != entry_count + 1)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "could not track exact entry order-to-request lineage";
            return false;
         }
         claimed_entry_order_tickets[entry_count] = ticket;
         claimed_entry_local_ids[entry_count] = prepared.local_request_id;
      }
      if(prepared.role == "timed_exit")
      {
         int exit_count = ArraySize(claimed_timed_exit_order_tickets);
         if(ArrayResize(claimed_timed_exit_order_tickets, exit_count + 1) != exit_count + 1 ||
            ArrayResize(claimed_timed_exit_local_ids, exit_count + 1) != exit_count + 1 ||
            ArrayResize(claimed_timed_exit_position_ids, exit_count + 1) != exit_count + 1)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "could not track exact timed-exit position lineage";
            return false;
         }
         claimed_timed_exit_order_tickets[exit_count] = ticket;
         claimed_timed_exit_local_ids[exit_count] = prepared.local_request_id;
         claimed_timed_exit_position_ids[exit_count] = prepared.position_id;
      }

      if(candidate.comment != prepared.client_tag ||
         candidate.symbol != prepared.symbol ||
         candidate.symbol != "XAUUSD" ||
         candidate.magic_number != expected_magic ||
         RavaNativeOrderSide(candidate.order_type) != prepared.side)
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "exact broker order ticket conflicts with tag, symbol, magic, or side";
         return false;
      }

      double requested_volume = StringToDouble(prepared.requested_volume_lots);
      if(!MathIsValidNumber(requested_volume) || requested_volume <= 0.0 ||
         !MathIsValidNumber(candidate.initial_volume) ||
         MathAbs(candidate.initial_volume - requested_volume) > 0.00000001)
      {
         state.status = RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH;
         state.reason = "broker order initial volume differs from requested volume";
         return false;
      }

      if(known_order_id == "")
      {
         RavaJournalEvent recovered;
         recovered.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
         recovered.account_mode = "";
         recovered.account_type = "";
         recovered.ask = "";
         recovered.bid = "";
         recovered.broker = "";
         recovered.client_tag = prepared.client_tag;
         recovered.deal_id = "";
         recovered.deal_reason = "";
         recovered.deal_reason_code = "";
         recovered.deal_server_utc_offset_seconds = "";
         recovered.deal_time_msc = "";
         recovered.deal_time_utc = "";
         recovered.deal_time_utc_status = "";
         recovered.event_id = "RECOVERED-ORDER-" + ticket;
         recovered.event_time_utc = RavaRecoveryObservationUtc();
         recovered.event_type = "ORDER_RECOVERED";
         recovered.exit_local_request_id = "";
         recovered.fill_price = "";
         recovered.fill_volume_lots = "";
         recovered.local_request_id = prepared.local_request_id;
         recovered.order_id = ticket;
         recovered.parent_local_request_id = "";
         recovered.pip_size = "";
         recovered.position_id = "";
         recovered.request_time_utc = "";
         recovered.requested_volume_lots = "";
         recovered.role = "";
         recovered.server_utc_offset_seconds = "";
         recovered.session = "";
         recovered.side = "";
         recovered.state = "";
         recovered.symbol = "";
         recovered.volatility_regime = "";
         if(!RavaNativeAppendEvent(recovered, state.reason))
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            return false;
         }
         state.recovered_orders++;
      }

      double filled_volume = 0.0;
      ulong seen_deal_tickets[];
      for(int deal_index = 0;
          deal_index < ArraySize(snapshot.historical_deals); deal_index++)
      {
         const RavaBrokerDeal deal = snapshot.historical_deals[deal_index];
         if(deal.order_ticket != candidate.ticket)
            continue;
         long expected_entry_type =
            (prepared.role == "entry" ? DEAL_ENTRY_IN :
             (prepared.role == "timed_exit" ? DEAL_ENTRY_OUT : -1));
         if(deal.magic_number != expected_magic ||
            deal.symbol != prepared.symbol ||
            RavaNativeDealSide(deal.deal_type) != prepared.side ||
            expected_entry_type < 0 ||
            deal.entry_type != expected_entry_type)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "deal linked by exact order ticket conflicts with symbol, magic, side, or entry/exit role";
            return false;
         }
         if(deal.volume <= 0.0 || deal.price <= 0.0 || deal.time_msc < 0 ||
            !MathIsValidNumber(deal.volume) || !MathIsValidNumber(deal.price))
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "matched broker deal has invalid execution properties";
            return false;
         }
         for(int seen = 0; seen < ArraySize(seen_deal_tickets); seen++)
         {
            if(seen_deal_tickets[seen] == deal.ticket)
            {
               state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
               state.reason = "duplicate broker deal ticket in history";
               return false;
            }
         }
         int seen_count = ArraySize(seen_deal_tickets);
         if(ArrayResize(seen_deal_tickets, seen_count + 1) != seen_count + 1)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "could not track broker deal tickets";
            return false;
         }
         seen_deal_tickets[seen_count] = deal.ticket;
         filled_volume += deal.volume;

         RavaJournalEvent prior_deal;
         string deal_id = (string)deal.ticket;
         if(prepared.role == "timed_exit")
         {
            RavaJournalEvent prior_exit;
            if(RavaNativeHasPositionExit(replay, deal_id, prior_exit))
            {
               if(prior_exit.order_id != ticket ||
                  prior_exit.position_id != (string)deal.position_id ||
                  prior_exit.side != RavaNativeDealSide(deal.deal_type) ||
                  (long)StringToInteger(prior_exit.deal_reason_code) != deal.reason_code ||
                  MathAbs(StringToDouble(prior_exit.fill_price) - deal.price) > 0.00000001 ||
                  MathAbs(StringToDouble(prior_exit.fill_volume_lots) - deal.volume) > 0.00000001 ||
                  (long)StringToInteger(prior_exit.deal_time_msc) != deal.time_msc)
               {
                  state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
                  state.reason = "broker timed-exit deal conflicts with position-linked exit event";
                  return false;
               }
               continue;
            }
            if(RavaNativeHasDeal(replay, deal_id, prior_deal))
            {
               state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
               state.reason = "legacy timed-exit deal lacks durable position lineage; recovery refuses to infer it";
               return false;
            }
            // Timed-exit fills are recorded in the separate position-exit pass.
            continue;
         }

         if(RavaNativeHasDeal(replay, deal_id, prior_deal))
         {
            if(prior_deal.order_id != ticket ||
               MathAbs(StringToDouble(prior_deal.fill_price) - deal.price) > 0.00000001 ||
               MathAbs(StringToDouble(prior_deal.fill_volume_lots) - deal.volume) > 0.00000001 ||
               (long)StringToInteger(prior_deal.deal_time_msc) != deal.time_msc ||
               (prior_deal.schema_version == 3 &&
                prior_deal.position_id != (string)deal.position_id))
            {
               state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
               state.reason = "broker entry deal ticket conflicts with journaled fill or position identifier";
               return false;
            }
            continue;
         }

         RavaJournalEvent captured;
         captured.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
         captured.account_mode = "";
         captured.account_type = "";
         captured.ask = "";
         captured.bid = "";
         captured.broker = "";
         captured.client_tag = prepared.client_tag;
         captured.deal_id = deal_id;
         captured.deal_reason = "";
         captured.deal_reason_code = "";
         captured.deal_server_utc_offset_seconds = "";
         captured.deal_time_msc = (string)deal.time_msc;
         captured.deal_time_utc = "";
         captured.deal_time_utc_status = "unknown";
         captured.event_id = prepared.local_request_id + "-DEAL-" + deal_id;
         captured.event_time_utc = RavaRecoveryObservationUtc();
         captured.event_type = "DEAL_RECORDED";
         captured.exit_local_request_id = "";
         captured.fill_price = DoubleToString(deal.price, 8);
         captured.fill_volume_lots = DoubleToString(deal.volume, 8);
         captured.local_request_id = prepared.local_request_id;
         captured.order_id = ticket;
         captured.parent_local_request_id = "";
         captured.pip_size = "";
         captured.position_id = (string)deal.position_id;
         captured.request_time_utc = "";
         captured.requested_volume_lots = "";
         captured.role = "";
         captured.server_utc_offset_seconds = "";
         captured.session = "";
         captured.side = "";
         captured.state = "";
         captured.symbol = "";
         captured.volatility_regime = "";
         if(!RavaNativeAppendEvent(captured, state.reason))
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            return false;
         }
         state.recovered_deals++;
      }

      if(!MathIsValidNumber(filled_volume) ||
         filled_volume > requested_volume + 0.00000001)
      {
         state.status = RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH;
         state.reason = "aggregate partial fill volume exceeds requested volume";
         return false;
      }

      if(candidate.is_active)
      {
         // A uniquely correlated active timed-exit order is restored as pending.
         // It must never be resubmitted merely because the EA restarted.
         if(prepared.role == "timed_exit")
         {
            if(candidate.current_volume <= 0.0 ||
               (state.timed_close_submitted &&
                state.timed_close_order_id != candidate.ticket))
            {
               state.status = RAVA_NATIVE_RECOVERY_AMBIGUOUS;
               state.reason = "multiple or invalid active timed-exit orders";
               return false;
            }
            state.timed_close_submitted = true;
            state.timed_close_order_id = candidate.ticket;
            continue;
         }

         // Active entry orders are not safe to adopt as an idle collector.
         state.status = RAVA_NATIVE_RECOVERY_UNRESOLVED;
         state.reason = "recognized active entry order remains unresolved";
         state.unresolved_requests++;
         continue;
      }

      if(candidate.order_state == ORDER_STATE_FILLED)
      {
         if(MathAbs(filled_volume - requested_volume) > 0.00000001)
         {
            state.status = RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH;
            state.reason = "filled historical order does not have exact aggregate deal volume";
            return false;
         }

         bool already_finalized = false;
         for(int event_index = 0; event_index < ArraySize(replay.events); event_index++)
         {
            if(replay.events[event_index].event_type == "REQUEST_STATE" &&
               replay.events[event_index].local_request_id == prepared.local_request_id &&
               replay.events[event_index].order_id == ticket &&
               replay.events[event_index].state == "finalized")
               already_finalized = true;
         }
         if(!already_finalized)
         {
            RavaJournalEvent finalized;
            finalized.schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
            finalized.account_mode = "";
            finalized.account_type = "";
            finalized.ask = "";
            finalized.bid = "";
            finalized.broker = "";
            finalized.client_tag = "";
            finalized.deal_id = "";
            finalized.deal_reason = "";
            finalized.deal_reason_code = "";
            finalized.deal_server_utc_offset_seconds = "";
            finalized.deal_time_msc = "";
            finalized.deal_time_utc = "";
            finalized.deal_time_utc_status = "";
            finalized.event_id = prepared.local_request_id + "-FINAL-" + ticket;
            finalized.event_time_utc = RavaRecoveryObservationUtc();
            finalized.event_type = "REQUEST_STATE";
            finalized.exit_local_request_id = "";
            finalized.fill_price = "";
            finalized.fill_volume_lots = "";
            finalized.local_request_id = prepared.local_request_id;
            finalized.order_id = ticket;
            finalized.parent_local_request_id = "";
            finalized.pip_size = "";
            finalized.position_id = "";
            finalized.request_time_utc = "";
            finalized.requested_volume_lots = "";
            finalized.role = "";
            finalized.server_utc_offset_seconds = "";
            finalized.session = "";
            finalized.side = "";
            finalized.state = "finalized";
            finalized.symbol = "";
            finalized.volatility_regime = "";
            if(!RavaNativeAppendEvent(finalized, state.reason))
            {
               state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
               return false;
            }
         }
      }
      else
      {
         // Cancelled, rejected, expired, or otherwise terminal-but-underfilled
         // states are not silently promoted to successful completion.
         state.status = RAVA_NATIVE_RECOVERY_UNRESOLVED;
         state.unresolved_requests++;
         state.reason = "historical order is not FILLED; lifecycle outcome needs explicit handling";
      }
   }

   // Re-read the journal after request reconciliation so newly recovered
   // entry fills participate in exact position-to-request exit lineage.
   RavaJournalReplayResult lineage_replay;
   string lineage_replay_reason = "";
   if(!RavaJournalReplay(lineage_replay, lineage_replay_reason))
   {
      state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
      state.reason = "journal replay after entry recovery failed: " + lineage_replay_reason;
      return false;
   }

   for(int exit_index = 0; exit_index < ArraySize(snapshot.historical_deals); exit_index++)
   {
      const RavaBrokerDeal exit_deal = snapshot.historical_deals[exit_index];
      if(exit_deal.entry_type != DEAL_ENTRY_IN &&
         exit_deal.entry_type != DEAL_ENTRY_OUT &&
         exit_deal.entry_type != DEAL_ENTRY_INOUT &&
         exit_deal.entry_type != DEAL_ENTRY_OUT_BY)
      {
         bool unknown_owned_position = false;
         for(int entry_index = 0;
             entry_index < ArraySize(snapshot.historical_deals); entry_index++)
         {
            const RavaBrokerDeal entry_deal = snapshot.historical_deals[entry_index];
            if(entry_deal.entry_type != DEAL_ENTRY_IN ||
               entry_deal.position_id != exit_deal.position_id ||
               entry_deal.symbol != "XAUUSD" ||
               entry_deal.magic_number != expected_magic)
               continue;
            for(int claim_index = 0;
                claim_index < ArraySize(claimed_entry_order_tickets); claim_index++)
            {
               if(claimed_entry_order_tickets[claim_index] ==
                  (string)entry_deal.order_ticket)
                  unknown_owned_position = true;
            }
         }
         if(unknown_owned_position || exit_deal.magic_number == expected_magic)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "owned position contains an unknown broker deal entry type";
            return false;
         }
         continue;
      }
      if(exit_deal.entry_type == DEAL_ENTRY_INOUT ||
         exit_deal.entry_type == DEAL_ENTRY_OUT_BY)
      {
         bool owned_position = false;
         for(int entry_index = 0;
             entry_index < ArraySize(snapshot.historical_deals); entry_index++)
         {
            const RavaBrokerDeal entry_deal = snapshot.historical_deals[entry_index];
            if(entry_deal.entry_type != DEAL_ENTRY_IN ||
               entry_deal.position_id != exit_deal.position_id ||
               entry_deal.symbol != "XAUUSD" ||
               entry_deal.magic_number != expected_magic)
               continue;
            for(int claim_index = 0;
                claim_index < ArraySize(claimed_entry_order_tickets); claim_index++)
            {
               if(claimed_entry_order_tickets[claim_index] ==
                  (string)entry_deal.order_ticket)
                  owned_position = true;
            }
         }
         if(owned_position || exit_deal.magic_number == expected_magic)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "owned position contains unsupported INOUT or close-by deal semantics";
            return false;
         }
         continue;
      }
      if(exit_deal.entry_type != DEAL_ENTRY_OUT)
         continue;
      if(exit_deal.symbol != "XAUUSD" || exit_deal.position_id <= 0)
         continue;

      string parent_local_id = "";
      for(int entry_index = 0;
          entry_index < ArraySize(snapshot.historical_deals); entry_index++)
      {
         const RavaBrokerDeal entry_deal = snapshot.historical_deals[entry_index];
         if(entry_deal.entry_type != DEAL_ENTRY_IN ||
            entry_deal.position_id != exit_deal.position_id ||
            entry_deal.symbol != "XAUUSD" ||
            entry_deal.magic_number != expected_magic)
            continue;
         for(int claim_index = 0;
             claim_index < ArraySize(claimed_entry_order_tickets); claim_index++)
         {
            if(claimed_entry_order_tickets[claim_index] !=
               (string)entry_deal.order_ticket)
               continue;
            string candidate_parent = claimed_entry_local_ids[claim_index];
            if(parent_local_id != "" && parent_local_id != candidate_parent)
            {
               state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
               state.reason = "broker position identifier maps to multiple prepared entry requests";
               return false;
            }
            parent_local_id = candidate_parent;
         }
      }

      if(parent_local_id == "")
      {
         if(exit_deal.magic_number == expected_magic)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "owned broker exit has no exact parent entry position lineage";
            return false;
         }
         continue;
      }

      // Reconcile total broker exit volume against every claimed entry fill
      // for this exact position. Individual partial exits are not sufficient:
      // their aggregate must never exceed the position's aggregate entry size.
      double entry_volume_by_position = 0.0;
      double exit_volume_by_position = 0.0;
      for(int volume_index = 0;
          volume_index < ArraySize(snapshot.historical_deals); volume_index++)
      {
         const RavaBrokerDeal volume_deal =
            snapshot.historical_deals[volume_index];
         if(volume_deal.position_id != exit_deal.position_id ||
            volume_deal.symbol != "XAUUSD")
            continue;

         if(volume_deal.entry_type == DEAL_ENTRY_IN &&
            volume_deal.magic_number == expected_magic)
         {
            bool claimed_entry_fill = false;
            for(int claim_index = 0;
                claim_index < ArraySize(claimed_entry_order_tickets); claim_index++)
            {
               if(claimed_entry_order_tickets[claim_index] ==
                  (string)volume_deal.order_ticket)
               {
                  claimed_entry_fill = true;
                  break;
               }
            }
            if(claimed_entry_fill)
               entry_volume_by_position += volume_deal.volume;
         }
         else if(volume_deal.entry_type == DEAL_ENTRY_OUT)
         {
            exit_volume_by_position += volume_deal.volume;
         }
      }

      if(!MathIsValidNumber(entry_volume_by_position) ||
         !MathIsValidNumber(exit_volume_by_position) ||
         entry_volume_by_position <= 0.0 ||
         exit_volume_by_position < 0.0 ||
         exit_volume_by_position > entry_volume_by_position + 0.00000001)
      {
         state.status = RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH;
         state.reason = "aggregate exit volume exceeds entry volume for position";
         return false;
      }

      int parent_prepared_index = -1;
      if(!RavaJournalFindPrepared(lineage_replay.events,
                                  ArraySize(lineage_replay.events),
                                  parent_local_id, parent_prepared_index) ||
         lineage_replay.events[parent_prepared_index].role != "entry")
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "position exit parent request is not a prepared entry";
         return false;
      }
      const RavaJournalEvent parent_prepared =
         lineage_replay.events[parent_prepared_index];
      string expected_exit_side =
         (parent_prepared.side == "buy" ? "sell" : "buy");
      if(RavaNativeDealSide(exit_deal.deal_type) != expected_exit_side ||
         !MathIsValidNumber(exit_deal.volume) || exit_deal.volume <= 0.0 ||
         !MathIsValidNumber(exit_deal.price) || exit_deal.price <= 0.0 ||
         exit_deal.time_msc < 0 || exit_deal.ticket == 0 ||
         exit_deal.order_ticket == 0)
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "broker exit has invalid direction or execution properties";
         return false;
      }

      string exit_local_id = "";
      for(int timed_index = 0;
          timed_index < ArraySize(claimed_timed_exit_order_tickets); timed_index++)
      {
         if(claimed_timed_exit_order_tickets[timed_index] !=
            (string)exit_deal.order_ticket)
            continue;
         if(claimed_timed_exit_position_ids[timed_index] !=
               (string)exit_deal.position_id)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "timed-exit order ticket is bound to another position identifier";
            return false;
         }
         string timed_local_id = claimed_timed_exit_local_ids[timed_index];
         int timed_prepared_index = -1;
         if(!RavaJournalFindPrepared(lineage_replay.events,
                                    ArraySize(lineage_replay.events),
                                    timed_local_id, timed_prepared_index) ||
            lineage_replay.events[timed_prepared_index].parent_local_request_id !=
               parent_local_id ||
            lineage_replay.events[timed_prepared_index].position_id !=
               (string)exit_deal.position_id)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "timed-exit order does not identify this exact parent position";
            return false;
         }
         if(exit_local_id != "" && exit_local_id != timed_local_id)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "broker exit order maps to multiple timed-exit requests";
            return false;
         }
         exit_local_id = timed_local_id;
      }

      string deal_id = (string)exit_deal.ticket;
      RavaJournalEvent prior_exit;
      if(RavaNativeHasPositionExit(lineage_replay, deal_id, prior_exit))
      {
         if(prior_exit.local_request_id != parent_local_id ||
            prior_exit.order_id != (string)exit_deal.order_ticket ||
            prior_exit.position_id != (string)exit_deal.position_id ||
            prior_exit.exit_local_request_id != exit_local_id ||
            prior_exit.deal_reason_code != (string)exit_deal.reason_code ||
            prior_exit.side != RavaNativeDealSide(exit_deal.deal_type) ||
            MathAbs(StringToDouble(prior_exit.fill_price) - exit_deal.price) > 0.00000001 ||
            MathAbs(StringToDouble(prior_exit.fill_volume_lots) - exit_deal.volume) > 0.00000001 ||
            (long)StringToInteger(prior_exit.deal_time_msc) != exit_deal.time_msc)
         {
            state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
            state.reason = "broker exit deal conflicts with its position-linked journal event";
            return false;
         }
         continue;
      }

      RavaJournalEvent legacy_deal;
      if(RavaNativeHasDeal(lineage_replay, deal_id, legacy_deal))
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         state.reason = "legacy deal event lacks position lineage; recovery refuses duplicate or inferred exit ownership";
         return false;
      }

      RavaJournalEvent captured_exit;
      ZeroMemory(captured_exit);
      captured_exit.schema_version = 3;
      captured_exit.account_mode = "";
      captured_exit.account_type = "";
      captured_exit.ask = "";
      captured_exit.bid = "";
      captured_exit.broker = "";
      captured_exit.client_tag = "";
      captured_exit.deal_id = deal_id;
      captured_exit.deal_reason =
         RavaNativeDealReasonToken(exit_deal.reason_code);
      captured_exit.deal_reason_code = (string)exit_deal.reason_code;
      captured_exit.deal_server_utc_offset_seconds = "";
      captured_exit.deal_time_msc = (string)exit_deal.time_msc;
      captured_exit.deal_time_utc = "";
      captured_exit.deal_time_utc_status = "unknown";
      captured_exit.event_id = parent_local_id + "-EXIT-" + deal_id;
      captured_exit.event_time_utc = RavaRecoveryObservationUtc();
      captured_exit.event_type = "POSITION_EXIT_RECORDED";
      captured_exit.exit_local_request_id = exit_local_id;
      captured_exit.fill_price = DoubleToString(exit_deal.price, 8);
      captured_exit.fill_volume_lots = DoubleToString(exit_deal.volume, 8);
      captured_exit.local_request_id = parent_local_id;
      captured_exit.order_id = (string)exit_deal.order_ticket;
      captured_exit.parent_local_request_id = "";
      captured_exit.pip_size = "";
      captured_exit.position_id = (string)exit_deal.position_id;
      captured_exit.request_time_utc = "";
      captured_exit.requested_volume_lots = "";
      captured_exit.role = "";
      captured_exit.server_utc_offset_seconds = "";
      captured_exit.session = "";
      captured_exit.side = RavaNativeDealSide(exit_deal.deal_type);
      captured_exit.state = "";
      captured_exit.symbol = "";
      captured_exit.volatility_regime = "";
      if(!RavaNativeAppendEvent(captured_exit, state.reason))
      {
         state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
         return false;
      }
      state.recovered_deals++;
   }

   RavaJournalReplayResult final_replay;
   string final_replay_reason = "";
   if(!RavaJournalReplay(final_replay, final_replay_reason))
   {
      state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
      state.reason = "final v3 position-lineage replay failed: " + final_replay_reason;
      return false;
   }

   if(!RavaNativeValidateOwnedDealClaims(snapshot, expected_magic,
                                             claimed_order_tickets,
                                             claimed_entry_order_tickets,
                                             state.reason))
   {
      state.status = RAVA_NATIVE_RECOVERY_CONFLICT;
      return false;
   }
   return (state.status == RAVA_NATIVE_RECOVERY_OK);
}


#endif // RAVA_JOURNAL_RECOVERY_MQH
