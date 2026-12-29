-- Tighten the initial DSSE shape check without rewriting historical rows.
-- NOT VALID preserves legacy rows while enforcing the strict contract on every
-- new INSERT and UPDATE (the table's append-only trigger rejects UPDATE anyway).
ALTER TABLE rni_news_translations
    DROP CONSTRAINT IF EXISTS rni_news_translations_rights_attestation_ck;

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
