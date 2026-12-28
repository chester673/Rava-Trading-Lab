-- Versioned rule-based news impact assessments and observed market reactions.

CREATE TABLE IF NOT EXISTS rni_news_impact_assessments (
    assessment_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    assessment_key CHAR(64) NOT NULL UNIQUE
        CHECK (assessment_key ~ '^[0-9a-f]{64}$'),
    provider_id TEXT NOT NULL,
    provider_item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    news_id TEXT NOT NULL,
    instrument_id TEXT NULL REFERENCES rni_instruments (instrument_id),
    direction TEXT NOT NULL
        CHECK (direction IN ('bullish', 'bearish', 'neutral', 'unknown')),
    impact_score NUMERIC(6,5) NOT NULL
        CHECK (impact_score >= 0 AND impact_score <= 1),
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    horizon_minutes INTEGER NOT NULL CHECK (horizon_minutes > 0),
    rule_version TEXT NOT NULL,
    evidence JSONB NOT NULL
        CHECK (jsonb_typeof(evidence) = 'array' AND jsonb_array_length(evidence) > 0),
    uncertainty JSONB NOT NULL
        CHECK (jsonb_typeof(uncertainty) = 'array' AND jsonb_array_length(uncertainty) > 0),
    assessed_at TIMESTAMPTZ NOT NULL,
    available_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (provider_id, provider_item_id, revision_id)
        REFERENCES rni_news_revisions (provider_id, provider_item_id, revision_id),
    CHECK (available_at <= assessed_at)
);

CREATE INDEX IF NOT EXISTS rni_news_impact_source_idx
    ON rni_news_impact_assessments
        (provider_id, provider_item_id, revision_id, assessed_at DESC);

CREATE INDEX IF NOT EXISTS rni_news_impact_instrument_idx
    ON rni_news_impact_assessments (instrument_id, assessed_at DESC);

CREATE TABLE IF NOT EXISTS rni_news_market_reactions (
    reaction_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id TEXT NOT NULL,
    provider_item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    news_id TEXT NOT NULL,
    instrument_id TEXT NOT NULL REFERENCES rni_instruments (instrument_id),
    event_time TIMESTAMPTZ NOT NULL,
    horizon_minutes INTEGER NOT NULL CHECK (horizon_minutes > 0),
    measurement_status TEXT NOT NULL
        CHECK (measurement_status IN ('measured', 'insufficient_data')),
    direction TEXT NOT NULL
        CHECK (direction IN ('bullish', 'bearish', 'neutral', 'unknown')),
    baseline_close NUMERIC NULL CHECK (baseline_close IS NULL OR baseline_close > 0),
    observed_close NUMERIC NULL CHECK (observed_close IS NULL OR observed_close > 0),
    return_bps NUMERIC NULL,
    range_bps NUMERIC NULL CHECK (range_bps IS NULL OR range_bps >= 0),
    spread_before_bps NUMERIC NULL
        CHECK (spread_before_bps IS NULL OR spread_before_bps >= 0),
    spread_after_bps NUMERIC NULL
        CHECK (spread_after_bps IS NULL OR spread_after_bps >= 0),
    market_data_source TEXT NOT NULL,
    market_data_version TEXT NOT NULL,
    bar_count INTEGER NOT NULL CHECK (bar_count >= 0),
    measured_at TIMESTAMPTZ NOT NULL,
    available_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (provider_id, provider_item_id, revision_id)
        REFERENCES rni_news_revisions (provider_id, provider_item_id, revision_id),
    CHECK (event_time <= measured_at),
    CHECK (available_at <= measured_at),
    CHECK (
        (measurement_status = 'measured'
            AND baseline_close IS NOT NULL
            AND observed_close IS NOT NULL
            AND return_bps IS NOT NULL
            AND range_bps IS NOT NULL
            AND bar_count > 0)
        OR
        (measurement_status = 'insufficient_data' AND return_bps IS NULL)
    ),
    UNIQUE (
        provider_id, provider_item_id, revision_id, instrument_id,
        horizon_minutes, market_data_source, market_data_version, measured_at
    )
);

CREATE INDEX IF NOT EXISTS rni_news_market_reactions_source_idx
    ON rni_news_market_reactions
        (provider_id, provider_item_id, revision_id, measured_at DESC);

CREATE INDEX IF NOT EXISTS rni_news_market_reactions_instrument_idx
    ON rni_news_market_reactions (instrument_id, measured_at DESC);

CREATE OR REPLACE FUNCTION rni_reject_impact_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'RNI impact and market reaction records are immutable snapshots';
END;
$$;

DROP TRIGGER IF EXISTS rni_news_impact_assessments_no_update
    ON rni_news_impact_assessments;
CREATE TRIGGER rni_news_impact_assessments_no_update
    BEFORE UPDATE ON rni_news_impact_assessments
    FOR EACH ROW EXECUTE FUNCTION rni_reject_impact_update();

DROP TRIGGER IF EXISTS rni_news_market_reactions_no_update
    ON rni_news_market_reactions;
CREATE TRIGGER rni_news_market_reactions_no_update
    BEFORE UPDATE ON rni_news_market_reactions
    FOR EACH ROW EXECUTE FUNCTION rni_reject_impact_update();
