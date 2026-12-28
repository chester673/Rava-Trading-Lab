"""Cross-asset instrument identity and news relevance tests."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from instruments import InstrumentAlias, InstrumentIdentity, InstrumentMaster
from relevance import map_news_to_instruments


AS_OF = "2026-12-28T12:00:00Z"


def identity(instrument_id, asset_class, code, **metadata):
    return InstrumentIdentity(
        instrument_id=instrument_id,
        asset_class=asset_class,
        canonical_code=code,
        metadata=metadata,
        valid_from="2020-01-01",
    )


def master_fixture():
    identities = [
        identity("fx-eurusd", "fx", "EURUSD", base_currency="EUR", quote_currency="USD"),
        identity("fx-gbpusd", "fx", "GBPUSD", base_currency="GBP", quote_currency="USD"),
        identity("fx-usdjpy", "fx", "USDJPY", base_currency="USD", quote_currency="JPY"),
        identity("metal-xauusd", "precious_metal", "XAUUSD", commodity="gold", base_asset="XAU"),
        identity("metal-copper", "industrial_metal", "HG", commodity="copper"),
        identity("energy-wti", "energy", "WTI", commodity="crude_oil", benchmark="WTI"),
        identity("equity-aapl", "equity", "AAPL", issuer_name="Apple Inc.", sector="technology", country="US"),
        identity("equity-msft", "equity", "MSFT", issuer_name="Microsoft Corporation", sector="technology", country="US"),
        identity("index-spx", "equity_index", "SPX500", country="US", region="North America"),
        identity("crypto-btcusd", "crypto", "BTCUSD", base_asset="BTC", quote_asset="USD"),
    ]
    aliases = [
        InstrumentAlias("BrokerA", "GOLD.pro", "metal-xauusd", "2025-01-01", "2026-06-30"),
        InstrumentAlias("BrokerA", "XAUUSD.r", "metal-xauusd", "2026-07-01", None),
    ]
    return InstrumentMaster(identities, aliases)


class NewsInstrumentRelevanceTests(unittest.TestCase):
    def setUp(self):
        self.master = master_fixture()

    def test_usd_macro_event_maps_to_all_matching_fx_pairs_with_distinct_scores(self):
        links = map_news_to_instruments(
            {
                "news_id": "news-1", "revision_id": "rev-1",
                "currency": "USD", "published_at": AS_OF,
            },
            self.master,
            assessed_at=AS_OF,
        )
        scores = {link.instrument_id: link.relevance_score for link in links}
        self.assertEqual(set(scores), {"fx-eurusd", "fx-gbpusd", "fx-usdjpy"})
        self.assertEqual(scores["fx-eurusd"], 0.9)
        self.assertEqual(scores["fx-usdjpy"], 0.85)

    def test_gold_and_energy_events_map_to_supported_commodity_instruments(self):
        gold = map_news_to_instruments(
            {"news_id": "gold-news", "revision_id": "r1", "commodity": "gold", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        oil = map_news_to_instruments(
            {"news_id": "oil-news", "revision_id": "r1", "commodity": "crude_oil", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual([link.instrument_id for link in gold], ["metal-xauusd"])
        self.assertEqual([link.instrument_id for link in oil], ["energy-wti"])


    def test_industrial_metal_and_country_exposure_map_only_to_supported_assets(self):
        copper = map_news_to_instruments(
            {"news_id": "copper-news", "revision_id": "r1", "commodity": "copper", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        country = map_news_to_instruments(
            {"news_id": "country-news", "revision_id": "r1", "country": "US", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual([link.instrument_id for link in copper], ["metal-copper"])
        self.assertEqual(
            {link.instrument_id for link in country},
            {"equity-aapl", "equity-msft", "index-spx"},
        )

    def test_equity_issuer_and_sector_links_are_explainable(self):
        links = map_news_to_instruments(
            {
                "news_id": "equity-news", "revision_id": "r1",
                "entities": ["Apple Inc."], "sector": "technology",
                "published_at": AS_OF,
            },
            self.master, assessed_at=AS_OF,
        )
        by_id = {link.instrument_id: link for link in links}
        self.assertIn("equity-aapl", by_id)
        self.assertIn("equity-msft", by_id)
        self.assertGreater(by_id["equity-aapl"].relevance_score, by_id["equity-msft"].relevance_score)
        self.assertTrue(by_id["equity-aapl"].evidence)
        self.assertTrue(by_id["equity-aapl"].rationale)

    def test_crypto_asset_entity_maps_only_to_matching_crypto_instrument(self):
        links = map_news_to_instruments(
            {"news_id": "crypto-news", "revision_id": "r1", "entities": ["BTC"], "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual([link.instrument_id for link in links], ["crypto-btcusd"])

    def test_aliases_are_provider_scoped_and_respect_effective_dates(self):
        old = self.master.resolve_alias("BrokerA", "GOLD.pro", "2026-03-01")
        new = self.master.resolve_alias("BrokerA", "XAUUSD.r", "2026-12-28")
        expired = self.master.resolve_alias("BrokerA", "GOLD.pro", "2026-12-28")
        wrong_broker = self.master.resolve_alias("BrokerB", "XAUUSD.r", "2026-12-28")
        self.assertEqual(old, "metal-xauusd")
        self.assertEqual(new, "metal-xauusd")
        self.assertIsNone(expired)
        self.assertIsNone(wrong_broker)

    def test_overlapping_aliases_are_ambiguous_and_never_guessed(self):
        ambiguous = InstrumentMaster(
            list(self.master.identities),
            [
                InstrumentAlias("BrokerX", "GOLD", "metal-xauusd", "2020-01-01", None),
                InstrumentAlias("BrokerX", "GOLD", "energy-wti", "2020-01-01", None),
            ],
        )
        self.assertIsNone(ambiguous.resolve_alias("BrokerX", "GOLD", "2026-12-28"))
        links = map_news_to_instruments(
            {
                "news_id": "alias-news", "revision_id": "r1",
                "provider_id": "BrokerX", "external_symbols": ["GOLD"],
                "published_at": AS_OF,
            },
            ambiguous, assessed_at=AS_OF,
        )
        self.assertEqual(len(links), 1)
        self.assertIsNone(links[0].instrument_id)
        self.assertEqual(links[0].confidence, "low")
        self.assertEqual(links[0].rationale, "ambiguous_external_symbol")



    def test_identity_effective_date_is_not_guessed_from_assessment_time(self):
        time_limited = InstrumentMaster([
            InstrumentIdentity(
                instrument_id="fx-newpair", asset_class="fx", canonical_code="USDXYZ",
                metadata={"base_currency": "USD", "quote_currency": "XYZ"},
                valid_from="2026-01-01",
            )
        ])
        links = map_news_to_instruments(
            {"news_id": "timeless-currency-news", "revision_id": "r1", "currency": "USD"},
            time_limited, assessed_at=AS_OF,
        )
        self.assertEqual(len(links), 1)
        self.assertIsNone(links[0].instrument_id)

    def test_alias_mapping_requires_source_effective_time_not_assessment_time(self):
        links = map_news_to_instruments(
            {
                "news_id": "timeless-alias-news", "revision_id": "r1",
                "provider_id": "BrokerA", "external_symbols": ["GOLD.pro"],
            },
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual(len(links), 1)
        self.assertIsNone(links[0].instrument_id)
        self.assertEqual(links[0].rationale, "missing_alias_effective_timestamp")

    def test_unsupported_commodity_is_reported_as_unmapped_not_falsely_covered(self):
        links = map_news_to_instruments(
            {"news_id": "unknown-news", "revision_id": "r1", "commodity": "lithium", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual(len(links), 1)
        self.assertIsNone(links[0].instrument_id)
        self.assertEqual(links[0].rationale, "no_supported_instrument_match")


    def test_unmatched_news_without_exposure_fields_still_has_explicit_evidence(self):
        links = map_news_to_instruments(
            {"news_id": "unmapped-news", "revision_id": "r1"},
            self.master, assessed_at=AS_OF,
        )
        self.assertEqual(len(links), 1)
        self.assertIsNone(links[0].instrument_id)
        self.assertTrue(links[0].evidence)
        self.assertEqual(links[0].evidence, ("no_matching_exposure_evidence",))

    def test_all_links_carry_method_version_evidence_and_assessment_time(self):
        links = map_news_to_instruments(
            {"news_id": "multi-news", "revision_id": "r1", "currency": "USD", "published_at": AS_OF},
            self.master, assessed_at=AS_OF,
        )
        self.assertTrue(all(link.method_version for link in links))
        self.assertTrue(all(link.evidence for link in links))
        self.assertTrue(all(link.assessed_at == AS_OF for link in links))
        self.assertTrue(all(link.confidence in {"high", "medium", "low"} for link in links))


    def test_instrument_and_relevance_json_schemas_are_valid_and_strict(self):
        from jsonschema import Draft202012Validator, ValidationError
        instrument_schema = json.loads((ROOT / "contracts/instrument.schema.json").read_text())
        link_schema = json.loads((ROOT / "contracts/news-instrument-link.schema.json").read_text())
        Draft202012Validator.check_schema(instrument_schema)
        Draft202012Validator.check_schema(link_schema)
        Draft202012Validator(instrument_schema).validate({
            "instrument_id": "fx-eurusd",
            "asset_class": "fx",
            "canonical_code": "EURUSD",
            "metadata": {"base_currency": "EUR", "quote_currency": "USD"},
            "valid_from": "2020-01-01",
            "valid_to": None,
        })
        Draft202012Validator(link_schema).validate({
            "news_id": "news-1",
            "revision_id": "rev-1",
            "instrument_id": "fx-eurusd",
            "relevance_score": 0.9,
            "confidence": "medium",
            "rationale": "currency_quote_exposure",
            "evidence": ["quote_currency:USD"],
            "method_version": "1.0.0",
            "assessed_at": AS_OF,
        })
        invalid_link = {
            "news_id": "news-1", "revision_id": "rev-1", "instrument_id": None,
            "relevance_score": 1.1, "confidence": "low", "rationale": "unknown",
            "evidence": ["unsupported"], "method_version": "1.0.0", "assessed_at": AS_OF,
        }
        with self.assertRaises(ValidationError):
            Draft202012Validator(link_schema).validate(invalid_link)

    def test_migration_defines_effective_dated_aliases_and_explainable_links(self):
        migration = (ROOT / "backend/migrations/0003_news_instruments.sql").read_text().lower()
        self.assertIn("create table if not exists rni_instruments", migration)
        self.assertIn("create table if not exists rni_instrument_aliases", migration)
        self.assertIn("valid_from date not null", migration)
        self.assertIn("valid_to date null", migration)
        self.assertIn("create table if not exists rni_news_instrument_links", migration)
        self.assertIn("foreign key (provider_id, provider_item_id, revision_id)", migration)


if __name__ == "__main__":
    unittest.main()
