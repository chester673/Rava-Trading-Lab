-- Canonical cross-asset instrument master and explainable news relevance links.

CREATE TABLE IF NOT EXISTS rni_instruments (
    instrument_id TEXT PRIMARY KEY,
    asset_class TEXT NOT NULL CHECK (
        asset_class IN (
            'fx', 'precious_metal', 'industrial_metal', 'energy',
            'equity_index', 'equity', 'crypto', 'other'
        )
    ),
    canonical_code TEXT NOT NULL,
    metadata JSONB NOT NULL CHECK (jsonb_typeof(metadata) = 'object'),
    valid_from DATE NOT NULL,
    valid_to DATE NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (valid_to IS NULL OR valid_to >= valid_from)
);

CREATE INDEX IF NOT EXISTS rni_instruments_class_code_idx
    ON rni_instruments (asset_class, canonical_code);

CREATE TABLE IF NOT EXISTS rni_instrument_aliases (
    provider_or_broker TEXT NOT NULL,
    external_symbol TEXT NOT NULL,
    instrument_id TEXT NOT NULL REFERENCES rni_instruments (instrument_id),
    valid_from DATE NOT NULL,
    valid_to DATE NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider_or_broker, external_symbol, instrument_id, valid_from),
    CHECK (valid_to IS NULL OR valid_to >= valid_from)
);

CREATE INDEX IF NOT EXISTS rni_instrument_alias_lookup_idx
    ON rni_instrument_aliases
        (provider_or_broker, external_symbol, valid_from, valid_to);

CREATE TABLE IF NOT EXISTS rni_news_instrument_links (
    link_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id TEXT NOT NULL,
    provider_item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    news_id TEXT NOT NULL,
    instrument_id TEXT NULL REFERENCES rni_instruments (instrument_id),
    relevance_score NUMERIC(6,5) NOT NULL
        CHECK (relevance_score >= 0 AND relevance_score <= 1),
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    rationale TEXT NOT NULL,
    evidence JSONB NOT NULL
        CHECK (jsonb_typeof(evidence) = 'array' AND jsonb_array_length(evidence) > 0),
    method_version TEXT NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (provider_id, provider_item_id, revision_id)
        REFERENCES rni_news_revisions
            (provider_id, provider_item_id, revision_id)
);

CREATE INDEX IF NOT EXISTS rni_news_instrument_links_source_idx
    ON rni_news_instrument_links
        (provider_id, provider_item_id, revision_id, assessed_at DESC);

CREATE INDEX IF NOT EXISTS rni_news_instrument_links_instrument_idx
    ON rni_news_instrument_links
        (instrument_id, assessed_at DESC);
