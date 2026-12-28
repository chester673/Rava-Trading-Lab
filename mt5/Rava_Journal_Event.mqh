//+------------------------------------------------------------------+
//| Canonical MT5 journal event serializer                           |
//| Emits the exact sorted-key JSON shape consumed by Python replay.  |
//+------------------------------------------------------------------+
#ifndef RAVA_JOURNAL_EVENT_MQH
#define RAVA_JOURNAL_EVENT_MQH

struct RavaJournalEvent
{
   string account_mode;
   string account_type;
   string ask;
   string bid;
   string broker;
   string client_tag;
   string deal_id;
   string deal_time_msc;
   string event_id;
   string event_time_utc;
   string event_type;
   string fill_price;
   string fill_volume_lots;
   string local_request_id;
   string order_id;
   string pip_size;
   string request_time_utc;
   string requested_volume_lots;
   string role;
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
   string output = "\\\"";
   int length = StringLen(value);
   for(int i = 0; i < length; i++)
   {
      ushort ch = (ushort)StringGetCharacter(value, i);
      if(ch == 34)
         output += "\\\\\\\"";
      else if(ch == 92)
         output += "\\\\\\\\";
      else if(ch == 8)
         output += "\\\\b";
      else if(ch == 9)
         output += "\\\\t";
      else if(ch == 10)
         output += "\\\\n";
      else if(ch == 12)
         output += "\\\\f";
      else if(ch == 13)
         output += "\\\\r";
      else if(ch < 32)
         output += StringFormat("\\\\u%04x", (int)ch);
      else if(ch >= 0xD800 && ch <= 0xDBFF)
      {
         // MQL5 strings are UTF-16. Preserve a valid surrogate pair as two
         // JSON Unicode escapes so UTF-8 conversion never splits the pair.
         ushort low_surrogate = 0;
         if(i + 1 < length)
            low_surrogate = (ushort)StringGetCharacter(value, i + 1);
         if(low_surrogate >= 0xDC00 && low_surrogate <= 0xDFFF)
         {
            output += StringFormat("\\\\u%04x\\\\u%04x",
                                   (int)ch, (int)low_surrogate);
            i++;
         }
         else
            output += StringFormat("\\\\u%04x", (int)ch);
      }
      else if(ch >= 0xDC00 && ch <= 0xDFFF)
      {
         // Keep an isolated low surrogate escaped rather than passing an
         // invalid UTF-16 code unit to the UTF-8 encoder.
         output += StringFormat("\\\\u%04x", (int)ch);
      }
      else
         output += StringSubstr(value, i, 1);
   }
   output += "\\\"";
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

// Validate the fields consumed by the Python replay contract before a
// semantically incomplete event is allowed into the append-only journal.
bool RavaJournalEventContractValid(const RavaJournalEvent &event)
{
   if(!RavaJournalRequired(event.event_id) ||
      !RavaJournalRequired(event.event_time_utc) ||
      !RavaJournalRequired(event.local_request_id))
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
              RavaJournalRequired(event.order_id));
   }

   if(event.event_type == "DEAL_RECORDED")
   {
      return (RavaJournalRequired(event.order_id) &&
              RavaJournalRequired(event.deal_id) &&
              RavaJournalRequired(event.fill_price) &&
              RavaJournalRequired(event.fill_volume_lots) &&
              RavaJournalRequired(event.deal_time_msc));
   }

   if(event.event_type == "REQUEST_STATE")
      return (RavaJournalRequired(event.order_id) &&
              event.state == "finalized");

   return false;
}

// All values are strings by contract. This mirrors Python's sorted-key,
// compact JSON envelope and avoids locale-dependent numeric serialization.
bool RavaJournalBuildCanonicalEvent(const RavaJournalEvent &event,
                                    string &event_json)
{
   if(!RavaJournalEventContractValid(event))
      return false;

   event_json = "{";
   bool first = true;
   RavaJsonAppendStringField(event_json, "account_mode", event.account_mode, first);
   RavaJsonAppendStringField(event_json, "account_type", event.account_type, first);
   RavaJsonAppendStringField(event_json, "ask", event.ask, first);
   RavaJsonAppendStringField(event_json, "bid", event.bid, first);
   RavaJsonAppendStringField(event_json, "broker", event.broker, first);
   RavaJsonAppendStringField(event_json, "client_tag", event.client_tag, first);
   RavaJsonAppendStringField(event_json, "deal_id", event.deal_id, first);
   RavaJsonAppendStringField(event_json, "deal_time_msc", event.deal_time_msc, first);
   RavaJsonAppendStringField(event_json, "event_id", event.event_id, first);
   RavaJsonAppendStringField(event_json, "event_time_utc", event.event_time_utc, first);
   RavaJsonAppendStringField(event_json, "event_type", event.event_type, first);
   RavaJsonAppendStringField(event_json, "fill_price", event.fill_price, first);
   RavaJsonAppendStringField(event_json, "fill_volume_lots", event.fill_volume_lots, first);
   RavaJsonAppendStringField(event_json, "local_request_id", event.local_request_id, first);
   RavaJsonAppendStringField(event_json, "order_id", event.order_id, first);
   RavaJsonAppendStringField(event_json, "pip_size", event.pip_size, first);
   RavaJsonAppendStringField(event_json, "request_time_utc", event.request_time_utc, first);
   RavaJsonAppendStringField(event_json, "requested_volume_lots", event.requested_volume_lots, first);
   RavaJsonAppendStringField(event_json, "role", event.role, first);
   RavaJsonAppendStringField(event_json, "session", event.session, first);
   RavaJsonAppendStringField(event_json, "side", event.side, first);
   RavaJsonAppendStringField(event_json, "state", event.state, first);
   RavaJsonAppendStringField(event_json, "symbol", event.symbol, first);
   RavaJsonAppendStringField(event_json, "volatility_regime", event.volatility_regime, first);
   event_json += "}";
   return true;
}

#endif // RAVA_JOURNAL_EVENT_MQH
