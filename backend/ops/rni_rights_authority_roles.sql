-- Run as DBA after migration 0010.
-- This NOLOGIN group is granted access only to the narrow canonical source view.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'rni_rights_source_reader'
    ) THEN
        CREATE ROLE rni_rights_source_reader NOLOGIN;
    END IF;
END;
$$;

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
