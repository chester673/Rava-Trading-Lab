"""News impact assessment and observed market reaction tests."""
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
        self.assertTrue(result.evidence)
        self.assertIsNotNone(result.uncertainty)


class MarketReactionTests(unittest.TestCase):
    def test_reaction_uses_closed_post_event_bars_and_reports_multiple_horizons(self):
        bars = [
            bar("09:55", "10:00", "100", spread="2"),
            bar("10:00", "10:05", "100.2", spread="2"),
            bar("10:05", "10:10", "101", spread="4", high="101.5", low="100.1"),
            bar("10:10", "10:15", "102", spread="5", high="102.5", low="100.8"),
        ]
        results = measure_market_reaction(
            "2026-12-28T10:05:00Z", bars,
            measured_at="2026-12-28T10:15:00Z",
            horizons_minutes=(5, 10),
        )
        by_horizon = {item.horizon_minutes: item for item in results}
        self.assertEqual(by_horizon[5].direction, "bullish")
        self.assertEqual(by_horizon[5].return_bps, "100.0000")
        self.assertEqual(by_horizon[5].spread_before_bps, "2")
        self.assertEqual(by_horizon[5].spread_after_bps, "4")
        self.assertEqual(by_horizon[10].return_bps, "200.0000")
        self.assertEqual(by_horizon[5].measurement_status, "measured")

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


if __name__ == "__main__":
    unittest.main()
