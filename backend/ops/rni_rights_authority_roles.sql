-- Run as DBA after migration 0010.
-- This NOLOGIN group is granted access only to the narrow canonical source view.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'rni_rights_source_reader'
    ) THEN
        CREATE ROLE rni_rights_source_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'rni_news_ingestion_writer'
    ) THEN
        CREATE ROLE rni_news_ingestion_writer NOLOGIN;
    END IF;
END;
$$;

GRANT USAGE ON SCHEMA public TO rni_news_ingestion_writer;

-- Ingestion may read and append source revisions, but cannot rewrite or erase them.
REVOKE ALL PRIVILEGES ON TABLE public.rni_news_revisions
    FROM PUBLIC, rni_news_ingestion_writer;
GRANT SELECT, INSERT ON TABLE public.rni_news_revisions
    TO rni_news_ingestion_writer;

-- Provider checkpoint/health is mutable; source revision history is not.
GRANT SELECT, INSERT, UPDATE ON TABLE public.rni_provider_state
    TO rni_news_ingestion_writer;
GRANT INSERT ON TABLE public.rni_news_quarantine
    TO rni_news_ingestion_writer;
GRANT USAGE, SELECT ON SEQUENCE public.rni_news_quarantine_quarantine_id_seq
    TO rni_news_ingestion_writer;

GRANT USAGE ON SCHEMA public TO rni_rights_source_reader;
REVOKE ALL PRIVILEGES ON TABLE public.rni_news_revisions
    FROM PUBLIC, rni_rights_source_reader;
REVOKE ALL PRIVILEGES ON TABLE public.rni_rights_canonical_source_v1
    FROM PUBLIC;
GRANT SELECT ON TABLE public.rni_rights_canonical_source_v1
    TO rni_rights_source_reader;

-- Do not grant INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER.
-- The source-reader login must not own the schema, view, or underlying table.
-- DBA may grant this role to one dedicated Rights Authority source-reader login.
