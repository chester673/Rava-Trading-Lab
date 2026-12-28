//+------------------------------------------------------------------+
//| Canonical MT5 journal event serializer                           |
//| Emits the exact sorted-key JSON shape consumed by Python replay.  |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_EVENT_MQH
#define RAVA_JOURNAL_EVENT_MQH

#ifndef RAVA_JOURNAL_SCHEMA_VERSION
#define RAVA_JOURNAL_SCHEMA_VERSION 3
#endif

struct RavaJournalEvent
{
   int schema_version;
   string account_mode;
   string account_type;
   string ask;
   string bid;
   string broker;
   string client_tag;
   string deal_id;
   string deal_reason;
   string deal_reason_code;
   string deal_server_utc_offset_seconds;
   string deal_time_msc;
   string deal_time_utc;
   string deal_time_utc_status;
   string event_id;
   string event_time_utc;
   string event_type;
   string exit_local_request_id;
   string fill_price;
   string fill_volume_lots;
   string local_request_id;
   string order_id;
   string parent_local_request_id;
   string pip_size;
   string position_id;
   string request_time_utc;
   string requested_volume_lots;
   string role;
   string server_utc_offset_seconds;
   string session;
   string side;
   string state;
   string symbol;
   string volatility_regime;
};

// Escape one UTF-16 code unit while preserving ordinary Unicode text.
// The final conversion to UTF-8 is performed by StringToCharArray.
string RavaJsonQuote(const string value)
{
   string output = "\"";
   int length = StringLen(value);
   for(int i = 0; i < length; i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch == 34)
         output += "\\\"";
      else if(ch == 92)
         output += "\\\\";
      else if(ch == 8)
         output += "\\b";
      else if(ch == 9)
         output += "\\t";
      else if(ch == 10)
         output += "\\n";
      else if(ch == 12)
         output += "\\f";
      else if(ch == 13)
         output += "\\r";
      else if(ch < 32)
         output += StringFormat("\\u%04x", (int)ch);
      else if(ch >= 0xD800 && ch <= 0xDBFF)
      {
         // MQL5 strings are UTF-16. Preserve a valid surrogate pair as two
         // JSON Unicode escapes so UTF-8 conversion never splits the pair.
         ushort low_surrogate = 0;
         if(i + 1 < length)
            low_surrogate = (ushort)StringGetCharacter(value, i + 1);
         if(low_surrogate >= 0xDC00 && low_surrogate <= 0xDFFF)
         {
            output += StringFormat("\\u%04x\\u%04x",
                                   (int)ch, (int)low_surrogate);
            i++;
         }
         else
            output += StringFormat("\\u%04x", (int)ch);
      }
      else if(ch >= 0xDC00 && ch <= 0xDFFF)
      {
         // Keep an isolated low surrogate escaped rather than passing an
         // invalid UTF-16 code unit to the UTF-8 encoder.
         output += StringFormat("\\u%04x", (int)ch);
      }
      else
         output += StringSubstr(value, i, 1);
   }
   output += "\"";
   return output;
}

void RavaJsonAppendStringField(string &json, const string key,
                               const string value, bool &first)
{
   if(!first)
      json += ",";
   json += RavaJsonQuote(key) + ":" + RavaJsonQuote(value);
   first = false;
}

bool RavaJournalRequired(const string value)
{
   return (StringLen(value) > 0);
}

bool RavaJournalPositiveIntegerString(const string value)
{
   long parsed = StringToInteger(value);
   return (parsed > 0 && IntegerToString(parsed) == value);
}

bool RavaJournalPositiveNumberString(const string value)
{
   double parsed = StringToDouble(value);
   return (MathIsValidNumber(parsed) && parsed > 0.0);
}

// Parse a canonical signed decimal UTC offset in seconds. Civil offsets
// outside the broadest legal zone range are rejected.
bool RavaJournalParseUtcOffset(const string value, long &offset)
{
   offset = 0;
   int length = StringLen(value);
   if(length == 0)
      return false;
   int position = 0;
   bool negative = false;
   if(StringGetCharacter(value, 0) == 45)
   {
      negative = true;
      position = 1;
   }
   if(position >= length)
      return false;
   if(StringGetCharacter(value, position) == 48 &&
      (length - position > 1 || negative))
      return false;

   long magnitude = 0;
   for(int i = position; i < length; i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch < 48 || ch > 57)
         return false;
      int digit = (int)ch - 48;
      if(magnitude > (50400 - digit) / 10)
         return false;
      magnitude = magnitude * 10 + digit;
   }
   if(magnitude > 50400)
      return false;
   offset = (negative ? -magnitude : magnitude);
   return true;
}

// Parse canonical UTC as YYYY-MM-DDTHH:MM:SSZ or with exactly three
// millisecond digits. Returns epoch milliseconds without local-time guessing.
bool RavaJournalParseCanonicalUtcMilliseconds(const string value,
                                             long &utc_milliseconds)
{
   utc_milliseconds = 0;
   int length = StringLen(value);
   if(length != 20 && length != 24)
      return false;
   if(StringGetCharacter(value, 4) != 45 ||
      StringGetCharacter(value, 7) != 45 ||
      StringGetCharacter(value, 10) != 84 ||
      StringGetCharacter(value, 13) != 58 ||
      StringGetCharacter(value, 16) != 58)
      return false;
   if((length == 20 && StringGetCharacter(value, 19) != 90) ||
      (length == 24 && (StringGetCharacter(value, 19) != 46 ||
                        StringGetCharacter(value, 23) != 90)))
      return false;

   for(int i = 0; i < 19; i++)
   {
      if(i == 4 || i == 7 || i == 10 || i == 13 || i == 16)
         continue;
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch < 48 || ch > 57)
         return false;
   }

   int milliseconds = 0;
   if(length == 24)
   {
      for(int i = 20; i < 23; i++)
      {
         ushort ch = (ushort)StringGetCharacter(value, i);
         if(ch < 48 || ch > 57)
            return false;
         milliseconds = milliseconds * 10 + (int)ch - 48;
      }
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
   if(canonical != StringSubstr(value, 0, 19))
      return false;

   utc_milliseconds = (long)parsed * 1000 + milliseconds;
   return true;
}

bool RavaJournalV2MetadataValid(const RavaJournalEvent &event)
{
   if(event.event_type == "REQUEST_PREPARED")
   {
      long request_offset = 0;
      return (RavaJournalParseUtcOffset(
                 event.server_utc_offset_seconds, request_offset) &&
              event.deal_time_utc == "" &&
              event.deal_server_utc_offset_seconds == "" &&
              event.deal_time_utc_status == "");
   }

   if(event.event_type == "DEAL_RECORDED" ||
      event.event_type == "POSITION_EXIT_RECORDED")
   {
      if(event.server_utc_offset_seconds != "")
         return false;
      long deal_server_milliseconds = StringToInteger(event.deal_time_msc);
      if(deal_server_milliseconds < 0 ||
         IntegerToString(deal_server_milliseconds) != event.deal_time_msc)
         return false;
      if(event.deal_time_utc_status == "unknown")
         return (event.deal_time_utc == "" &&
                 event.deal_server_utc_offset_seconds == "");
      if(event.deal_time_utc_status != "observed")
         return false;

      long deal_offset = 0;
      long observed_utc_milliseconds = 0;
      if(!RavaJournalParseUtcOffset(
            event.deal_server_utc_offset_seconds, deal_offset) ||
         !RavaJournalParseCanonicalUtcMilliseconds(
            event.deal_time_utc, observed_utc_milliseconds))
         return false;
      if(StringLen(event.deal_time_utc) == 24 &&
         (deal_server_milliseconds % 1000) == 0)
         return false; // Canonical seconds omit a redundant .000 fraction.
      long expected_utc_milliseconds =
         deal_server_milliseconds - deal_offset * 1000;
      return (expected_utc_milliseconds == observed_utc_milliseconds);
   }

   return (event.server_utc_offset_seconds == "" &&
           event.deal_time_utc == "" &&
           event.deal_server_utc_offset_seconds == "" &&
           event.deal_time_utc_status == "");
}

bool RavaJournalV3MetadataValid(const RavaJournalEvent &event)
{
   if(!RavaJournalV2MetadataValid(event))
      return false;

   if(event.event_type == "DEAL_RECORDED")
   {
      long position_id = StringToInteger(event.position_id);
      return (position_id > 0 &&
              IntegerToString(position_id) == event.position_id &&
              event.deal_reason == "" &&
              event.deal_reason_code == "" &&
              event.exit_local_request_id == "" &&
              event.parent_local_request_id == "");
   }

   if(event.event_type == "POSITION_EXIT_RECORDED")
   {
      long position_id = StringToInteger(event.position_id);
      long reason_code = StringToInteger(event.deal_reason_code);
      bool reason_valid =
         (event.deal_reason == "sl" ||
          event.deal_reason == "tp" ||
          event.deal_reason == "client" ||
          event.deal_reason == "mobile" ||
          event.deal_reason == "web" ||
          event.deal_reason == "expert" ||
          event.deal_reason == "stop_out" ||
          event.deal_reason == "rollover" ||
          event.deal_reason == "variation_margin" ||
          event.deal_reason == "split" ||
          event.deal_reason == "other");
      bool reason_code_valid = false;
      if(event.deal_reason == "client")
         reason_code_valid = (reason_code == DEAL_REASON_CLIENT);
      else if(event.deal_reason == "mobile")
         reason_code_valid = (reason_code == DEAL_REASON_MOBILE);
      else if(event.deal_reason == "web")
         reason_code_valid = (reason_code == DEAL_REASON_WEB);
      else if(event.deal_reason == "expert")
         reason_code_valid = (reason_code == DEAL_REASON_EXPERT);
      else if(event.deal_reason == "sl")
         reason_code_valid = (reason_code == DEAL_REASON_SL);
      else if(event.deal_reason == "tp")
         reason_code_valid = (reason_code == DEAL_REASON_TP);
      else if(event.deal_reason == "stop_out")
         reason_code_valid = (reason_code == DEAL_REASON_SO);
      else if(event.deal_reason == "rollover")
         reason_code_valid = (reason_code == DEAL_REASON_ROLLOVER);
      else if(event.deal_reason == "variation_margin")
         reason_code_valid = (reason_code == DEAL_REASON_VMARGIN);
      else if(event.deal_reason == "split")
         reason_code_valid = (reason_code == DEAL_REASON_SPLIT);
      else
         reason_code_valid =
            (reason_code != DEAL_REASON_CLIENT &&
             reason_code != DEAL_REASON_MOBILE &&
             reason_code != DEAL_REASON_WEB &&
             reason_code != DEAL_REASON_EXPERT &&
             reason_code != DEAL_REASON_SL &&
             reason_code != DEAL_REASON_TP &&
             reason_code != DEAL_REASON_SO &&
             reason_code != DEAL_REASON_ROLLOVER &&
             reason_code != DEAL_REASON_VMARGIN &&
             reason_code != DEAL_REASON_SPLIT);
      return (position_id > 0 &&
              IntegerToString(position_id) == event.position_id &&
              reason_code >= 0 &&
              IntegerToString(reason_code) == event.deal_reason_code &&
              reason_valid && reason_code_valid &&
              event.parent_local_request_id == "");
   }

   if(event.event_type == "REQUEST_PREPARED" && event.role == "timed_exit")
   {
      long position_id = StringToInteger(event.position_id);
      return (position_id > 0 &&
              IntegerToString(position_id) == event.position_id &&
              RavaJournalRequired(event.parent_local_request_id) &&
              event.deal_reason == "" &&
              event.deal_reason_code == "" &&
              event.exit_local_request_id == "");
   }

   return (event.position_id == "" &&
           event.deal_reason == "" &&
           event.deal_reason_code == "" &&
           event.exit_local_request_id == "" &&
           event.parent_local_request_id == "");
}

// Validate the fields consumed by the Python replay contract before a
// semantically incomplete event is allowed into the append-only journal.
bool RavaJournalEventContractValid(const RavaJournalEvent &event)
{
   int schema_version = event.schema_version;
   if(schema_version == 0)
      schema_version = RAVA_JOURNAL_SCHEMA_VERSION;
   if(schema_version != 1 && schema_version != 2 &&
      schema_version != RAVA_JOURNAL_SCHEMA_VERSION)
      return false;
   if(!RavaJournalRequired(event.event_id) ||
      !RavaJournalRequired(event.event_time_utc) ||
      !RavaJournalRequired(event.local_request_id))
      return false;

   if(schema_version == 1)
   {
      if(event.server_utc_offset_seconds != "" ||
         event.deal_time_utc != "" ||
         event.deal_server_utc_offset_seconds != "" ||
         event.deal_time_utc_status != "")
         return false;
   }
   else if(schema_version == 2 && !RavaJournalV2MetadataValid(event))
      return false;
   else if(schema_version == 3 && !RavaJournalV3MetadataValid(event))
      return false;

   if(event.event_type == "REQUEST_PREPARED")
   {
      return (RavaJournalRequired(event.client_tag) &&
              RavaJournalRequired(event.request_time_utc) &&
              RavaJournalRequired(event.broker) &&
              RavaJournalRequired(event.account_type) &&
              event.account_mode == "demo" &&
              event.symbol == "XAUUSD" &&
              (event.side == "buy" || event.side == "sell") &&
              RavaJournalRequired(event.role) &&
              RavaJournalRequired(event.bid) &&
              RavaJournalRequired(event.ask) &&
              RavaJournalRequired(event.requested_volume_lots) &&
              RavaJournalRequired(event.pip_size) &&
              RavaJournalRequired(event.session) &&
              RavaJournalRequired(event.volatility_regime));
   }

   if(event.event_type == "ORDER_BOUND" ||
      event.event_type == "ORDER_RECOVERED")
   {
      return (RavaJournalRequired(event.client_tag) &&
              RavaJournalRequired(event.order_id) &&
              (schema_version != 3 ||
               RavaJournalPositiveIntegerString(event.order_id)));
   }

   if(event.event_type == "DEAL_RECORDED")
   {
      return (RavaJournalRequired(event.order_id) &&
              RavaJournalRequired(event.deal_id) &&
              RavaJournalRequired(event.fill_price) &&
              RavaJournalRequired(event.fill_volume_lots) &&
              RavaJournalRequired(event.deal_time_msc) &&
              (schema_version != 3 ||
               (RavaJournalPositiveIntegerString(event.order_id) &&
                RavaJournalPositiveIntegerString(event.deal_id) &&
                RavaJournalPositiveIntegerString(event.position_id) &&
                RavaJournalPositiveNumberString(event.fill_price) &&
                RavaJournalPositiveNumberString(event.fill_volume_lots))));
   }

   if(event.event_type == "POSITION_EXIT_RECORDED")
   {
      return (schema_version == 3 &&
              RavaJournalRequired(event.order_id) &&
              RavaJournalRequired(event.deal_id) &&
              RavaJournalPositiveIntegerString(event.order_id) &&
              RavaJournalPositiveIntegerString(event.deal_id) &&
              RavaJournalPositiveIntegerString(event.position_id) &&
              RavaJournalRequired(event.side) &&
              RavaJournalPositiveNumberString(event.fill_price) &&
              RavaJournalPositiveNumberString(event.fill_volume_lots) &&
              RavaJournalRequired(event.deal_time_msc) &&
              RavaJournalRequired(event.deal_reason) &&
              RavaJournalRequired(event.deal_reason_code));
   }

   if(event.event_type == "REQUEST_STATE")
      return (RavaJournalRequired(event.order_id) &&
              (schema_version != 3 ||
               RavaJournalPositiveIntegerString(event.order_id)) &&
              event.state == "finalized");

   return false;
}

// All values are strings by contract. Schema v1 keeps its exact 24-key
// canonical wire shape; schema v2 adds four lexically sorted timestamp fields.
bool RavaJournalBuildCanonicalEvent(const RavaJournalEvent &event,
                                    string &event_json)
{
   if(!RavaJournalEventContractValid(event))
      return false;

   int schema_version = event.schema_version;
   if(schema_version == 0)
      schema_version = RAVA_JOURNAL_SCHEMA_VERSION;

   event_json = "{";
   bool first = true;
   RavaJsonAppendStringField(event_json, "account_mode", event.account_mode, first);
   RavaJsonAppendStringField(event_json, "account_type", event.account_type, first);
   RavaJsonAppendStringField(event_json, "ask", event.ask, first);
   RavaJsonAppendStringField(event_json, "bid", event.bid, first);
   RavaJsonAppendStringField(event_json, "broker", event.broker, first);
   RavaJsonAppendStringField(event_json, "client_tag", event.client_tag, first);
   RavaJsonAppendStringField(event_json, "deal_id", event.deal_id, first);
   if(schema_version == 3)
   {
      RavaJsonAppendStringField(event_json, "deal_reason", event.deal_reason, first);
      RavaJsonAppendStringField(event_json, "deal_reason_code", event.deal_reason_code, first);
   }
   if(schema_version == 2 || schema_version == 3)
      RavaJsonAppendStringField(event_json, "deal_server_utc_offset_seconds",
                                event.deal_server_utc_offset_seconds, first);
   RavaJsonAppendStringField(event_json, "deal_time_msc", event.deal_time_msc, first);
   if(schema_version == 2)
   {
      RavaJsonAppendStringField(event_json, "deal_time_utc", event.deal_time_utc, first);
      RavaJsonAppendStringField(event_json, "deal_time_utc_status",
                                event.deal_time_utc_status, first);
   }
   RavaJsonAppendStringField(event_json, "event_id", event.event_id, first);
   RavaJsonAppendStringField(event_json, "event_time_utc", event.event_time_utc, first);
   RavaJsonAppendStringField(event_json, "event_type", event.event_type, first);
   if(schema_version == 3)
      RavaJsonAppendStringField(event_json, "exit_local_request_id",
                                event.exit_local_request_id, first);
   RavaJsonAppendStringField(event_json, "fill_price", event.fill_price, first);
   RavaJsonAppendStringField(event_json, "fill_volume_lots", event.fill_volume_lots, first);
   RavaJsonAppendStringField(event_json, "local_request_id", event.local_request_id, first);
   RavaJsonAppendStringField(event_json, "order_id", event.order_id, first);
   if(schema_version == 3)
      RavaJsonAppendStringField(event_json, "parent_local_request_id",
                                event.parent_local_request_id, first);
   RavaJsonAppendStringField(event_json, "pip_size", event.pip_size, first);
   if(schema_version == 3)
      RavaJsonAppendStringField(event_json, "position_id", event.position_id, first);
   RavaJsonAppendStringField(event_json, "request_time_utc", event.request_time_utc, first);
   RavaJsonAppendStringField(event_json, "requested_volume_lots", event.requested_volume_lots, first);
   RavaJsonAppendStringField(event_json, "role", event.role, first);
   if(schema_version == 2 || schema_version == 3)
      RavaJsonAppendStringField(event_json, "server_utc_offset_seconds",
                                event.server_utc_offset_seconds, first);
   RavaJsonAppendStringField(event_json, "session", event.session, first);
   RavaJsonAppendStringField(event_json, "side", event.side, first);
   RavaJsonAppendStringField(event_json, "state", event.state, first);
   RavaJsonAppendStringField(event_json, "symbol", event.symbol, first);
   RavaJsonAppendStringField(event_json, "volatility_regime", event.volatility_regime, first);
   event_json += "}";
   return true;
}

#endif // RAVA_JOURNAL_EVENT_MQH
