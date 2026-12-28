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
   string output = "\"";
   for(int i = 0; i < StringLen(value); i++)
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

// All values are strings by contract. This mirrors Python's sorted-key,
// compact JSON envelope and avoids locale-dependent numeric serialization.
bool RavaJournalBuildCanonicalEvent(const RavaJournalEvent &event,
                                    string &event_json)
{
   if(StringLen(event.event_id) == 0 ||
      StringLen(event.event_type) == 0 ||
      StringLen(event.event_time_utc) == 0)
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
