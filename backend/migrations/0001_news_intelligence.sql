-- Rava News Intelligence durable storage.
-- Apply through the Trading Lab backend migration runner, never to the robot DB.

CREATE TABLE IF NOT EXISTS rni_news_revisions (
    provider_id TEXT NOT NULL,
    provider_item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    revision_sequence INTEGER NOT NULL CHECK (revision_sequence > 0),
    supersedes_revision_id TEXT NULL,
    content_hash CHAR(64) NOT NULL
        CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    record JSONB NOT NULL
        CHECK (jsonb_typeof(record) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT rni_news_revisions_pk
        PRIMARY KEY (provider_id, provider_item_id, revision_id),
    CONSTRAINT rni_news_revisions_sequence_uq
        UNIQUE (provider_id, provider_item_id, revision_sequence),
    CONSTRAINT rni_news_revisions_predecessor_fk
        FOREIGN KEY (provider_id, provider_item_id, supersedes_revision_id)
        REFERENCES rni_news_revisions
            (provider_id, provider_item_id, revision_id)
        DEFERRABLE INITIALLY IMMEDIATE,
    CONSTRAINT rni_news_revisions_initial_lineage_ck
        CHECK (
            (revision_sequence = 1 AND supersedes_revision_id IS NULL)
            OR
            (revision_sequence > 1 AND supersedes_revision_id IS NOT NULL)
        )
);

CREATE INDEX IF NOT EXISTS rni_news_revisions_item_order_idx
    ON rni_news_revisions
        (provider_id, provider_item_id, revision_sequence DESC);

CREATE TABLE IF NOT EXISTS rni_provider_state (
    provider_id TEXT PRIMARY KEY,
    cursor TEXT NULL,
    fresh BOOLEAN NOT NULL DEFAULT FALSE,
    last_attempt_at TIMESTAMPTZ NULL,
    last_successful_fetch_at TIMESTAMPTZ NULL,
    last_error TEXT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rni_news_quarantine (
    quarantine_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id TEXT NOT NULL,
    provider_item_id TEXT NULL,
    item_kind TEXT NULL,
    reason_code TEXT NOT NULL,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS rni_news_quarantine_provider_time_idx
    ON rni_news_quarantine (provider_id, quarantined_at DESC);
