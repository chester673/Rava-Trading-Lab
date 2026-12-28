-- Versioned Persian translation artifacts.
-- Source articles remain immutable in rni_news_revisions. This table stores
-- derived translations only and links them to the exact source identity/hash.

CREATE TABLE IF NOT EXISTS rni_news_translations (
    translation_id UUID PRIMARY KEY,
    idempotency_key CHAR(64) NOT NULL UNIQUE
        CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
    source_id TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    source_text_hash CHAR(64) NOT NULL
        CHECK (source_text_hash ~ '^[0-9a-f]{64}$'),
    source_language TEXT NOT NULL,
    target_language TEXT NOT NULL,
    translated_text TEXT NULL,
    engine_id TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    glossary_version TEXT NOT NULL,
    translated_at TIMESTAMPTZ NOT NULL,
    quality_status TEXT NOT NULL
        CHECK (quality_status IN ('integrity_passed', 'integrity_failed', 'unavailable')),
    review_status TEXT NOT NULL
        CHECK (review_status IN ('pending', 'needs_review', 'human_reviewed')),
    revision INTEGER NOT NULL CHECK (revision > 0),
    supersedes_translation_id UUID NULL,
    reviewer_id TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT rni_news_translations_source_revision_uq
        UNIQUE (source_id, source_revision, source_text_hash, target_language,
                engine_id, engine_version, glossary_version, revision),
    CONSTRAINT rni_news_translations_supersedes_fk
        FOREIGN KEY (supersedes_translation_id)
        REFERENCES rni_news_translations (translation_id)
        DEFERRABLE INITIALLY IMMEDIATE,
    CONSTRAINT rni_news_translations_lineage_ck
        CHECK (
            (revision = 1 AND supersedes_translation_id IS NULL)
            OR
            (revision > 1 AND supersedes_translation_id IS NOT NULL)
        ),
    CONSTRAINT rni_news_translations_text_status_ck
        CHECK (
            (quality_status = 'unavailable' AND translated_text IS NULL)
            OR
            (quality_status <> 'unavailable' AND translated_text IS NOT NULL)
        ),
    CONSTRAINT rni_news_translations_human_review_ck
        CHECK (
            (review_status = 'human_reviewed' AND reviewer_id IS NOT NULL)
            OR
            (review_status <> 'human_reviewed')
        )
);

CREATE INDEX IF NOT EXISTS rni_news_translations_source_idx
    ON rni_news_translations (source_id, source_revision, translated_at DESC);

CREATE OR REPLACE FUNCTION rni_reject_translation_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'RNI translation artifacts are append-only; insert a new revision';
END;
$$;

DROP TRIGGER IF EXISTS rni_news_translations_no_update
    ON rni_news_translations;

CREATE TRIGGER rni_news_translations_no_update
    BEFORE UPDATE ON rni_news_translations
    FOR EACH ROW
    EXECUTE FUNCTION rni_reject_translation_update();
