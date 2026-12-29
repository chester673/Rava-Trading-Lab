-- Read-only canonical source projection for the independent RNI Rights Authority.
-- The view exposes only the exact source identity and title/body fields required
-- for field-specific hashing. The underlying revision record remains private.

CREATE OR REPLACE FUNCTION rni_reject_source_revision_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS 'BEGIN RAISE EXCEPTION ''RNI source revisions are immutable snapshots'' USING ERRCODE = ''55000''; END;';

DROP TRIGGER IF EXISTS rni_news_revisions_immutable_trg ON rni_news_revisions;
CREATE TRIGGER rni_news_revisions_immutable_trg
BEFORE UPDATE OR DELETE ON rni_news_revisions
FOR EACH ROW EXECUTE FUNCTION rni_reject_source_revision_mutation();

DROP TRIGGER IF EXISTS rni_news_revisions_no_truncate_trg ON rni_news_revisions;
CREATE TRIGGER rni_news_revisions_no_truncate_trg
BEFORE TRUNCATE ON rni_news_revisions
FOR EACH STATEMENT EXECUTE FUNCTION rni_reject_source_revision_mutation();

ALTER TABLE rni_news_revisions
    ADD COLUMN IF NOT EXISTS source_contract_version TEXT NULL;

ALTER TABLE rni_news_revisions
    DROP CONSTRAINT IF EXISTS rni_news_revisions_source_contract_version_ck;
ALTER TABLE rni_news_revisions
    ADD CONSTRAINT rni_news_revisions_source_contract_version_ck
    CHECK (source_contract_version IS NULL OR
           source_contract_version = 'rni-canonical-source-v1') NOT VALID;

CREATE OR REPLACE VIEW rni_rights_canonical_source_v1
WITH (security_barrier = true)
AS
SELECT
    provider_id,
    provider_item_id,
    revision_id AS source_revision,
    record->>'schema_version' AS record_schema_version,
    record->>'provider_id' AS record_provider_id,
    record->>'provider_item_id' AS record_provider_item_id,
    record->>'revision_id' AS record_source_revision,
    record->>'headline' AS title_text,
    record->>'body' AS body_text,
    source_contract_version
FROM rni_news_revisions
WHERE record->>'schema_version' = '1.0.0'
  AND source_contract_version = 'rni-canonical-source-v1';
