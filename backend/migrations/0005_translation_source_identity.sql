-- Add an explicit relational link from translation artifacts to the exact
-- provider item and source revision. Legacy rows remain readable, while all
-- new writes must carry a valid source identity and satisfy the FK.
-- This migration is deliberately rerunnable because the integration suite
-- applies the complete migration set for each isolated test case.

ALTER TABLE rni_news_translations
    ADD COLUMN IF NOT EXISTS provider_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS provider_item_id TEXT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'rni_news_translations_source_identity_ck'
          AND conrelid = 'rni_news_translations'::regclass
    ) THEN
        ALTER TABLE rni_news_translations
            ADD CONSTRAINT rni_news_translations_source_identity_ck
            CHECK (provider_id IS NOT NULL AND provider_item_id IS NOT NULL)
            NOT VALID;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'rni_news_translations_source_revision_fk'
          AND conrelid = 'rni_news_translations'::regclass
    ) THEN
        ALTER TABLE rni_news_translations
            ADD CONSTRAINT rni_news_translations_source_revision_fk
            FOREIGN KEY (provider_id, provider_item_id, source_revision)
            REFERENCES rni_news_revisions (provider_id, provider_item_id, revision_id)
            NOT VALID;
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS rni_news_translations_source_fk_idx
    ON rni_news_translations (provider_id, provider_item_id, source_revision);
