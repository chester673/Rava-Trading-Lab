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
                CASE
                    WHEN rights_attestation IS NULL THEN FALSE
                    WHEN jsonb_typeof(rights_attestation) <> 'object' THEN FALSE
                    WHEN NOT (rights_attestation ?& ARRAY['payloadType', 'payload', 'signatures']) THEN FALSE
                    WHEN rights_attestation - ARRAY['payloadType', 'payload', 'signatures'] <> '{}'::jsonb THEN FALSE
                    WHEN rights_attestation->>'payloadType' <> 'application/vnd.in-toto+json' THEN FALSE
                    WHEN jsonb_typeof(rights_attestation->'payload') <> 'string' THEN FALSE
                    WHEN btrim(rights_attestation->>'payload') = '' THEN FALSE
                    WHEN jsonb_typeof(rights_attestation->'signatures') <> 'array' THEN FALSE
                    WHEN jsonb_array_length(rights_attestation->'signatures') <> 1 THEN FALSE
                    WHEN jsonb_typeof((rights_attestation->'signatures')->0) <> 'object' THEN FALSE
                    WHEN NOT (((rights_attestation->'signatures')->0) ?& ARRAY['keyid', 'sig']) THEN FALSE
                    WHEN ((rights_attestation->'signatures')->0) - ARRAY['keyid', 'sig'] <> '{}'::jsonb THEN FALSE
                    WHEN jsonb_typeof(((rights_attestation->'signatures')->0)->'keyid') <> 'string' THEN FALSE
                    WHEN btrim(((rights_attestation->'signatures')->0)->>'keyid') = '' THEN FALSE
                    WHEN jsonb_typeof(((rights_attestation->'signatures')->0)->'sig') <> 'string' THEN FALSE
                    WHEN btrim(((rights_attestation->'signatures')->0)->>'sig') = '' THEN FALSE
                    ELSE TRUE
                END
            ) NOT VALID;
    END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS rni_news_translations_rights_attestation_idx
    ON rni_news_translations USING GIN (rights_attestation);
