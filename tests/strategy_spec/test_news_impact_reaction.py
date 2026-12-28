"""News impact assessment and observed market reaction tests."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from impact_reaction import (
    ImpactRule,
    MarketBar,
    assess_news_impact,
    measure_market_reaction,
)


def make_link(instrument_id, evidence, confidence="high"):
    return {
        "news_id": "news-1",
        "provider_id": "provider-a",
        "provider_item_id": "item-1",
        "revision_id": "rev-1",
        "instrument_id": instrument_id,
        "relevance_score": 0.9,
        "confidence": confidence,
        "rationale": "currency_exposure",
        "evidence": evidence,
        "method_version": "1.0.0",
        "assessed_at": "2026-12-28T10:00:00Z",
    }


def make_rule():
    return ImpactRule(
        event_category="employment",
        positive_surprise_currency_effect=1,
        horizon_minutes=60,
        surprise_scale="100000",
        version="1.0.0",
    )


def bar(start, end, close, *, available=None, spread="2", high=None, low=None, complete=True):
    return MarketBar(
        open_time=f"2026-12-28T{start}:00Z",
        close_time=f"2026-12-28T{end}:00Z",
        open_price="100",
        high_price=high or str(close),
        low_price=low or "100",
        close_price=str(close),
        available_at=f"2026-12-28T{available or end}:00Z",
        spread_bps=spread,
        complete=complete,
    )


class NewsImpactAssessmentTests(unittest.TestCase):
    def test_positive_currency_surprise_maps_differently_to_base_and_quote(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "250000", "forecast": "150000", "unit": "jobs",
            "release_at": "2026-12-28T10:00:00Z",
        }
        eurusd = assess_news_impact(
            event, make_link("fx-eurusd", ["quote_currency:USD"]),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        usdjpy = assess_news_impact(
            event, make_link("fx-usdjpy", ["base_currency:USD"]),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(eurusd.direction, "bearish")
        self.assertEqual(usdjpy.direction, "bullish")
        self.assertEqual(eurusd.horizon_minutes, 60)

    def test_negative_surprise_reverses_currency_pair_direction(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "100000", "forecast": "150000", "unit": "jobs",
            "release_at": "2026-12-28T10:00:00Z",
        }
        result = assess_news_impact(
            event, make_link("fx-eurusd", ["quote_currency:USD"]),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(result.direction, "bullish")

    def test_missing_actual_or_forecast_fails_closed_to_unknown(self):
        for event in (
            {"category": "employment", "currency": "USD", "forecast": "150000", "unit": "jobs"},
            {"category": "employment", "currency": "USD", "actual": "250000", "unit": "jobs"},
        ):
            result = assess_news_impact(
                event, make_link("fx-eurusd", ["quote_currency:USD"]),
                make_rule(), assessed_at="2026-12-28T10:01:00Z",
            )
            self.assertEqual(result.direction, "unknown")
            self.assertEqual(result.impact_score, 0)

    def test_missing_or_unresolved_instrument_mapping_is_unknown(self):
        result = assess_news_impact(
            {
                "category": "employment", "currency": "USD",
                "actual": "250000", "forecast": "150000", "unit": "jobs",
            },
            make_link(None, ["currency:USD"], confidence="low"),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(result.direction, "unknown")
        self.assertIn("instrument_mapping_unresolved", result.uncertainty)

    def test_impact_assessment_never_uses_unreleased_or_unavailable_news(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "250000", "forecast": "150000", "unit": "jobs",
            "release_at": "2026-12-28T10:00:00Z",
            "available_at": "2026-12-28T10:00:00Z",
        }
        link = {**make_link("fx-eurusd", ["quote_currency:USD"]), "assessed_at": "2026-12-28T09:59:00Z"}
        before_release = assess_news_impact(
            event, link, make_rule(), assessed_at="2026-12-28T09:59:00Z"
        )
        self.assertEqual(before_release.direction, "unknown")
        self.assertIn("assessment_precedes_release", before_release.uncertainty)

        unavailable = {**event, "available_at": "2026-12-28T10:02:00Z"}
        available_link = {**link, "assessed_at": "2026-12-28T10:01:00Z"}
        too_early = assess_news_impact(
            unavailable, available_link, make_rule(), assessed_at="2026-12-28T10:01:00Z"
        )
        self.assertEqual(too_early.direction, "unknown")
        self.assertIn("event_not_yet_available", too_early.uncertainty)

        future_link = {**link, "assessed_at": "2026-12-28T10:02:00Z"}
        late_mapping = assess_news_impact(
            event, future_link, make_rule(), assessed_at="2026-12-28T10:01:00Z"
        )
        self.assertEqual(late_mapping.direction, "unknown")
        self.assertIn("mapping_assessment_after_impact_time", late_mapping.uncertainty)

    def test_rule_category_mismatch_does_not_infer_direction(self):
        event = {
            "category": "inflation", "currency": "USD",
            "actual": "3.5", "forecast": "3.0", "unit": "percent",
        }
        result = assess_news_impact(
            event, make_link("fx-eurusd", ["quote_currency:USD"]),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(result.direction, "unknown")
        self.assertIn("no_matching_impact_rule", result.uncertainty)

    def test_neutral_surprise_and_low_mapping_confidence_remain_conservative(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "150000", "forecast": "150000", "unit": "jobs",
        }
        result = assess_news_impact(
            event, make_link("fx-eurusd", ["quote_currency:USD"], confidence="low"),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(result.direction, "neutral")
        self.assertEqual(result.impact_score, 0)
        self.assertEqual(result.confidence, "low")

    def test_impact_assessment_requires_canonical_provider_source_identity(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "250000", "forecast": "150000", "unit": "jobs",
        }
        for field in ("provider_id", "provider_item_id"):
            link = make_link("fx-eurusd", ["quote_currency:USD"])
            link.pop(field)
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "provider_id"):
                    assess_news_impact(
                        event, link, make_rule(),
                        assessed_at="2026-12-28T10:01:00Z",
                    )

    def test_assessment_retains_rule_version_evidence_and_uncertainty(self):
        event = {
            "category": "employment", "currency": "USD",
            "actual": "250000", "forecast": "150000", "unit": "jobs",
            "release_at": "2026-12-28T10:00:00Z",
        }
        result = assess_news_impact(
            event, make_link("fx-eurusd", ["quote_currency:USD"]),
            make_rule(), assessed_at="2026-12-28T10:01:00Z",
        )
        self.assertEqual(result.rule_version, "1.0.0")
        self.assertEqual(result.source_revision, "rev-1")
        self.assertEqual(result.provider_id, "provider-a")
        self.assertEqual(result.provider_item_id, "item-1")
        self.assertEqual(result.available_at, "2026-12-28T10:01:00Z")
        self.assertTrue(result.evidence)
        self.assertIsNotNone(result.uncertainty)


class MarketReactionTests(unittest.TestCase):
    def test_reaction_uses_closed_post_event_bars_and_reports_multiple_horizons(self):
        bars = [
            bar("09:55", "10:00", "100", spread="2"),
            bar("10:00", "10:05", "100.2", spread="2"),
            bar("10:05", "10:10", "101", spread="4", high="101.5", low="99.9"),
            bar("10:10", "10:15", "102", spread="5", high="102.5", low="99.8"),
        ]
        results = measure_market_reaction(
            "2026-12-28T10:05:00Z", bars,
            measured_at="2026-12-28T10:15:00Z",
            horizons_minutes=(5, 10),
        )
        by_horizon = {item.horizon_minutes: item for item in results}
        self.assertEqual(by_horizon[5].direction, "bullish")
        self.assertEqual(by_horizon[5].return_bps, "79.8403")
        self.assertEqual(by_horizon[5].spread_before_bps, "2")
        self.assertEqual(by_horizon[5].spread_after_bps, "4")
        self.assertEqual(by_horizon[10].return_bps, "179.6407")
        self.assertEqual(by_horizon[5].measurement_status, "measured")
        self.assertEqual(by_horizon[5].bar_count, 2)

    def test_future_or_not_yet_available_bars_are_excluded(self):
        bars = [
            bar("09:55", "10:00", "100"),
            bar("10:05", "10:10", "101", available="10:20"),
        ]
        results = measure_market_reaction(
            "2026-12-28T10:00:00Z", bars,
            measured_at="2026-12-28T10:15:00Z",
            horizons_minutes=(5,),
        )
        self.assertEqual(results[0].measurement_status, "insufficient_data")
        self.assertIsNone(results[0].return_bps)

    def test_incomplete_bars_are_not_used_as_observed_market_reaction(self):
        bars = [
            bar("09:55", "10:00", "100"),
            bar("10:00", "10:05", "101", complete=False),
        ]
        results = measure_market_reaction(
            "2026-12-28T10:00:00Z", bars,
            measured_at="2026-12-28T10:05:00Z",
            horizons_minutes=(5,),
        )
        self.assertEqual(results[0].measurement_status, "insufficient_data")

    def test_missing_pre_event_baseline_is_explicit(self):
        bars = [bar("10:05", "10:10", "101")]
        results = measure_market_reaction(
            "2026-12-28T10:00:00Z", bars,
            measured_at="2026-12-28T10:10:00Z",
            horizons_minutes=(5,),
        )
        self.assertEqual(results[0].measurement_status, "insufficient_data")
        self.assertIsNone(results[0].baseline_close)


class ImpactReactionSchemaTests(unittest.TestCase):
    def test_impact_and_market_reaction_schemas_are_valid_and_strict(self):
        from jsonschema import Draft202012Validator, ValidationError
        impact_schema = json.loads((ROOT / "contracts/news-impact-assessment.schema.json").read_text())
        reaction_schema = json.loads((ROOT / "contracts/news-market-reaction.schema.json").read_text())
        rule_schema = json.loads((ROOT / "contracts/news-impact-rule.schema.json").read_text())
        Draft202012Validator.check_schema(impact_schema)
        Draft202012Validator.check_schema(reaction_schema)
        Draft202012Validator.check_schema(rule_schema)
        Draft202012Validator(rule_schema).validate({
            "event_category": "employment",
            "positive_surprise_currency_effect": 1,
            "horizon_minutes": 60,
            "surprise_scale": "100000",
            "version": "1.0.0",
        })
        valid_impact = {
            "news_id": "news-1", "provider_id": "provider-a",
            "provider_item_id": "item-1", "source_revision": "rev-1",
            "instrument_id": "fx-eurusd",
            "direction": "bearish", "impact_score": 0.8, "confidence": "medium",
            "horizon_minutes": 60, "rule_version": "1.0.0",
            "evidence": ["currency:USD"], "uncertainty": ["rule_based_estimate_not_market_observation"],
            "assessed_at": "2026-12-28T10:01:00Z", "available_at": "2026-12-28T10:01:00Z",
        }
        Draft202012Validator(impact_schema).validate(valid_impact)
        with self.assertRaises(ValidationError):
            Draft202012Validator(impact_schema).validate({
                key: value for key, value in valid_impact.items()
                if key != "provider_item_id"
            })
        valid_reaction = {
            "news_id": "news-1", "provider_id": "provider-a",
            "provider_item_id": "item-1", "source_revision": "rev-1",
            "instrument_id": "fx-eurusd", "event_time": "2026-12-28T10:00:00Z", "horizon_minutes": 5,
            "measurement_status": "measured", "direction": "bullish",
            "baseline_close": "1.10000", "observed_close": "1.10110",
            "return_bps": "10.0000", "range_bps": "15.0000",
            "spread_before_bps": "2.0", "spread_after_bps": "4.0",
            "market_data_source": "fixture-market", "market_data_version": "1.0.0",
            "bar_count": 1, "measured_at": "2026-12-28T10:10:00Z",
            "available_at": "2026-12-28T10:10:00Z",
        }
        Draft202012Validator(reaction_schema).validate(valid_reaction)
        with self.assertRaises(ValidationError):
            Draft202012Validator(reaction_schema).validate({
                key: value for key, value in valid_reaction.items()
                if key != "provider_id"
            })
        invalid_rule = {
            "event_category": "employment",
            "positive_surprise_currency_effect": 0,
            "horizon_minutes": 60,
            "surprise_scale": "100000",
            "version": "1.0.0",
        }
        with self.assertRaises(ValidationError):
            Draft202012Validator(rule_schema).validate(invalid_rule)
        invalid_reaction = {**valid_reaction, "return_bps": None}
        with self.assertRaises(ValidationError):
            Draft202012Validator(reaction_schema).validate(invalid_reaction)

    def test_migration_defines_immutable_impact_and_reaction_snapshots(self):
        migration = (ROOT / "backend/migrations/0004_news_impact_reactions.sql").read_text().lower()
        self.assertIn("create table if not exists rni_news_impact_assessments", migration)
        self.assertIn("create table if not exists rni_news_market_reactions", migration)
        self.assertIn("available_at <= assessed_at", migration)
        self.assertIn("available_at <= measured_at", migration)
        self.assertIn("before update on rni_news_impact_assessments", migration)
        self.assertIn("before update on rni_news_market_reactions", migration)


if __name__ == "__main__":
    unittest.main()
