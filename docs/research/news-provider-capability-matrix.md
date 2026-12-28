# Rava News Intelligence — Provider Capability Matrix

- **Reviewed:** 2026-12-28
- **Scope:** Intended Rava use: backend collection, permitted retention, internal research/analysis, Persian translation/derived analysis, and separate display/redistribution to Rava users.
- **Decision vocabulary:** `approved`, `approved_with_limits`, `rejected`, `pending_verification`.
- **Important:** This is an engineering capability review, not legal advice. A provider is not production-approved until the relevant written terms, contract, and distribution rights are verified for the actual Rava deployment.

## Summary

| Provider | Candidate coverage | Current decision | Main reason / next gate |
|---|---|---|---|
| Forex Factory | Economic calendar and forex news | **rejected for current standard terms** | Official notices prohibit copying, republication, or redistribution of calendar/news content and FEED data without prior written consent. No scraping or unofficial extraction. Re-evaluate only with written permission and an expressly permitted access method. |
| Trading Economics | Economic calendar, historical indicators, markets, news and alerts | **pending_verification** | API and custom/mobile application use are documented; subscription pricing depends on features, volume and distribution. Written confirmation is still required for Rava's retention, Persian translation/derivatives, multi-user display and redistribution scope. |
| Alpha Vantage | News & sentiment covering stocks, crypto, forex and topics; broader market APIs | **pending_verification** | News API coverage exists, but platform terms default to personal/non-commercial use unless otherwise agreed in writing. Commercial use requires contacting the provider; Rava-specific storage, translation and display rights are not cleared. |
| Newsquawk | Real-time financial news and research | **rejected for standard license** | Standard terms restrict use to internal purposes and prohibit distribution, commercial exploitation and derivative works. Not compatible with Rava's multi-user translated news product absent a separately negotiated license. |

**No provider is currently approved for production ingestion or user-facing distribution.** Do not enable a connector, scrape a website, store source content, or publish translations based only on this matrix.

## Evidence and capability notes

### Forex Factory

- Official notices: https://www.forexfactory.com/notices
- The notices state that hosted content is copyrighted and that copying, republication or redistribution of calendar schedules/specifications, news mix/comments and FEED data is prohibited without prior written consent.
- The terms also restrict access to methods other than the interface and instructions provided by Fair Economy, Inc.
- **Decision:** `rejected` for the intended Rava use under the currently reviewed standard terms.
- **Reconsideration gate:** written permission that explicitly covers the selected programmatic access method, the relevant content types, retention, translation/derivative works, in-app display and redistribution. Do not treat ordinary website availability as an API or scraping permission.

### Trading Economics

- API overview: https://api.tradingeconomics.com/
- API and distribution information: https://tradingeconomics.com/analytics/api.aspx
- Pricing and plan features: https://tradingeconomics.com/api/pricing.aspx
- Official materials describe historical data, a real-time economic calendar, updates, news/alerts and use in custom-developed applications or public/mobile websites. Subscription pricing is adjusted according to features, request volume and distribution.
- **Decision:** `pending_verification`.
- **Required written answers:** whether the selected plan permits persistent raw and normalized storage; Persian translation and other derivative content; display to multiple Rava users; caching and historical research; retention after termination; attribution; and whether Rava's commercial/distribution model requires a separate license or enterprise agreement.
- No purchase or trial is authorized by this review.

### Alpha Vantage

- API documentation: https://www.alphavantage.co/documentation/
- Terms of service: https://www.alphavantage.co/terms_of_service/
- The documentation describes live and historical market news/sentiment covering stocks, cryptocurrencies and forex, with ticker/topic filters. The terms describe personal, non-commercial use as the default and direct commercial users to contact Alpha Vantage.
- **Decision:** `pending_verification`.
- **Required written answers:** commercial multi-user application rights; storage and retention; Persian translation and model-generated derivatives; redistribution/display; historical data depth and availability timestamps; attribution and quotas.

### Newsquawk

- Terms: https://www.newsquawk.com/terms
- The standard license is limited to internal purposes and restricts distribution, commercial exploitation, modification and derivative works.
- **Decision:** `rejected` for the intended Rava multi-user translated-news product under standard terms.
- A separately negotiated license would need to explicitly authorize the Rava use case before reconsideration.

## Review and activation policy

1. Review each content type independently: calendar event, headline, article body, and derived translation/summary.
2. Record programmatic access, collection, storage, internal research/analysis, translation/derivative, display, redistribution, attribution, retention, history depth, update latency, first-seen/availability timestamps, quotas and cost. Internal research is a separate right: it is not inferred from storage, display or redistribution.
3. Attach exact evidence references and a review date. Missing evidence or unknown rights remain `pending_verification`.
4. A prohibited required right makes the candidate `rejected` for that use. Limited rights must be represented explicitly and enforced by the connector and storage layer.
5. Re-review on contract, terms, plan, product, or distribution changes; record the new review as a new version rather than overwriting the old decision.
6. Only a provider decision of `approved` or explicitly scoped `approved_with_limits`, backed by written evidence for the actual Rava deployment, may proceed to connector implementation. The evaluator's status alone does not grant legal permission.

## Out of scope

This matrix does not select a paid plan, create provider accounts, accept terms, purchase data, enable a connector, or determine the legal position for any jurisdiction. Those decisions require separate review and explicit authorization.
