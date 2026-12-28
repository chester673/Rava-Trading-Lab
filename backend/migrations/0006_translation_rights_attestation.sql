-- Persist the signed, revision-bound rights decision with every translation.
-- Existing rows remain NULL for historical audit; new application writes must
-- provide a DSSE envelope. This migration is rerunnable in isolated test DBs.

ALTER TABLE rni_news_translations
    ADD COLUMN IF NOT EXISTS rights_attestation JSONB NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'rni_news_translations_rights_attestation_ck'
          AND conrelid = 'rni_news_translations'::regclass
    ) THEN
        ALTER TABLE rni_news_translations
            ADD CONSTRAINT rni_news_translations_rights_attestation_ck
            CHECK (
                rights_attestation IS NULL
                OR (
                    jsonb_typeof(rights_attestation) = 'object'
                    AND rights_attestation ? 'payloadType'
                    AND rights_attestation ? 'payload'
                    AND rights_attestation ? 'signatures'
                )
            ) NOT VALID;
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS rni_news_translations_rights_attestation_idx
    ON rni_news_translations USING GIN (rights_attestation);
