-- Field-specific source and translation contract for RNI v1.
-- Legacy single-text rows retain NULL v1 columns; no historical data is inferred.
-- V1 rows have two field hashes, not a fabricated concatenated source_text_hash.
ALTER TABLE rni_news_translations
    ALTER COLUMN source_text_hash DROP NOT NULL;

ALTER TABLE rni_news_translations
    ADD COLUMN IF NOT EXISTS source_contract_version TEXT NULL,
    ADD COLUMN IF NOT EXISTS source_title_hash CHAR(64) NULL,
    ADD COLUMN IF NOT EXISTS source_body_hash CHAR(64) NULL,
    ADD COLUMN IF NOT EXISTS translated_title TEXT NULL,
    ADD COLUMN IF NOT EXISTS translated_body TEXT NULL,
    ADD COLUMN IF NOT EXISTS title_quality_status TEXT NULL,
    ADD COLUMN IF NOT EXISTS body_quality_status TEXT NULL,
    ADD COLUMN IF NOT EXISTS title_review_status TEXT NULL,
    ADD COLUMN IF NOT EXISTS body_review_status TEXT NULL;

-- V1 uses translated_title/body, never a fabricated combined translated_text.
ALTER TABLE rni_news_translations
    DROP CONSTRAINT IF EXISTS rni_news_translations_text_status_ck;

ALTER TABLE rni_news_translations
    ADD CONSTRAINT rni_news_translations_text_status_ck
    CHECK (
        (
            source_contract_version = 'rni-canonical-source-v1'
            AND source_text_hash IS NULL
            AND translated_text IS NULL
        )
        OR
        (
            source_contract_version IS NULL
            AND (
                (quality_status = 'unavailable' AND translated_text IS NULL)
                OR (quality_status <> 'unavailable' AND translated_text IS NOT NULL)
            )
        )
    ) NOT VALID;

-- No default is assigned during the compatibility rollout. The v1 writer must
-- explicitly set the contract marker and supply both complete fields. The
-- legacy writer remains identifiable by NULL until that path is retired.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'rni_news_translations_source_contract_ck'
          AND conrelid = 'rni_news_translations'::regclass
    ) THEN
        ALTER TABLE rni_news_translations
            ADD CONSTRAINT rni_news_translations_source_contract_ck
            CHECK (
                (
                    source_contract_version IS NULL
                    AND source_text_hash IS NOT NULL
                    AND source_title_hash IS NULL
                    AND source_body_hash IS NULL
                    AND translated_title IS NULL
                    AND translated_body IS NULL
                    AND title_quality_status IS NULL
                    AND body_quality_status IS NULL
                    AND title_review_status IS NULL
                    AND body_review_status IS NULL
                )
                OR
                (
                    source_contract_version = 'rni-canonical-source-v1'
                    AND source_text_hash IS NULL
                    AND source_title_hash IS NOT NULL
                    AND source_title_hash ~ '^[0-9a-f]{64}$'
                    AND source_body_hash IS NOT NULL
                    AND source_body_hash ~ '^[0-9a-f]{64}$'
                    AND title_quality_status IN ('integrity_passed', 'integrity_failed', 'unavailable')
                    AND body_quality_status IN ('integrity_passed', 'integrity_failed', 'unavailable')
                    AND title_review_status IN ('pending', 'needs_review', 'human_reviewed')
                    AND body_review_status IN ('pending', 'needs_review', 'human_reviewed')
                    AND (
                        (title_quality_status = 'unavailable' AND title_review_status = 'pending')
                        OR (title_quality_status = 'integrity_failed' AND title_review_status = 'needs_review')
                        OR (title_quality_status = 'integrity_passed' AND title_review_status IN ('pending', 'human_reviewed'))
                    )
                    AND (
                        (body_quality_status = 'unavailable' AND body_review_status = 'pending')
                        OR (body_quality_status = 'integrity_failed' AND body_review_status = 'needs_review')
                        OR (body_quality_status = 'integrity_passed' AND body_review_status IN ('pending', 'human_reviewed'))
                    )
                    AND (
                        (title_review_status <> 'human_reviewed'
                         AND body_review_status <> 'human_reviewed')
                        OR reviewer_id IS NOT NULL
                    )
                    AND (
                        (
                            translated_title IS NULL
                            AND translated_body IS NULL
                            AND title_quality_status = 'unavailable'
                            AND body_quality_status = 'unavailable'
                            AND title_review_status = 'pending'
                            AND body_review_status = 'pending'
                        )
                        OR
                        (
                            translated_title IS NOT NULL
                            AND translated_title ~ '[^[:space:]]'
                            AND translated_body IS NOT NULL
                            AND translated_body ~ '[^[:space:]]'
                            AND title_quality_status <> 'unavailable'
                            AND body_quality_status <> 'unavailable'
                        )
                    )
                )
            ) NOT VALID;
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS rni_news_translations_v1_source_idx
    ON rni_news_translations (
        provider_id, provider_item_id, source_revision,
        source_title_hash, source_body_hash, target_language
    )
    WHERE source_contract_version = 'rni-canonical-source-v1';

CREATE UNIQUE INDEX IF NOT EXISTS rni_news_translations_v1_idempotency_identity_uq
    ON rni_news_translations (
        provider_id, provider_item_id, source_revision,
        source_title_hash, source_body_hash, target_language,
        engine_id, engine_version, glossary_version, revision
    )
    WHERE source_contract_version = 'rni-canonical-source-v1';
