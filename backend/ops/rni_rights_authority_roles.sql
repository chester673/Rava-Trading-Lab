-- Run as DBA after migrations 0013, 0014 and 0015 and backend/ops/rni_translation_roles.sql.
-- The Rights Authority receives SELECT plus narrow SECURITY DEFINER write capabilities.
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
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'rni_rights_authority_writer'
    ) THEN
        CREATE ROLE rni_rights_authority_writer NOLOGIN;
    END IF;
END;
$$;

-- PostgreSQL requires CREATE on the containing schema while transferring function ownership.
-- Grant it only for this bootstrap window; no runtime connection receives this role.
GRANT CREATE ON SCHEMA public TO rni_schema_owner;
-- The schema-owner function role executes the narrowly scoped SECURITY DEFINER routines.
GRANT SELECT, INSERT ON TABLE public.rni_rights_decisions,
    public.rni_rights_decision_events, public.rni_translation_permits,
    public.rni_rights_authority_policy TO rni_schema_owner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.rni_rights_decision_current,
    public.rni_translation_permits TO rni_schema_owner;
GRANT USAGE, SELECT ON SEQUENCE public.rni_rights_decision_events_event_id_seq
    TO rni_schema_owner;

ALTER FUNCTION public.rni_append_rights_decision_v1(
    TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT
) OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_revoke_rights_decision_v1(TEXT,INTEGER,TEXT,TEXT,TEXT)
    OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT)
    OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT)
    OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT)
    OWNER TO rni_schema_owner;
REVOKE CREATE ON SCHEMA public FROM rni_schema_owner;

GRANT USAGE ON SCHEMA public TO rni_rights_authority_writer;
REVOKE ALL PRIVILEGES ON TABLE public.rni_rights_decisions,
    public.rni_rights_decision_current, public.rni_rights_decision_events,
    public.rni_news_translations, public.rni_translation_permits,
    public.rni_translation_provider_operations
    FROM PUBLIC, rni_rights_authority_writer;
GRANT SELECT ON TABLE public.rni_rights_decisions,
    public.rni_rights_decision_current TO rni_rights_authority_writer;
REVOKE ALL PRIVILEGES ON SEQUENCE public.rni_rights_decision_events_event_id_seq
    FROM PUBLIC, rni_rights_authority_writer;
GRANT EXECUTE ON FUNCTION public.rni_append_rights_decision_v1(
    TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT
) TO rni_rights_authority_writer;
GRANT EXECUTE ON FUNCTION public.rni_revoke_rights_decision_v1(TEXT,INTEGER,TEXT,TEXT,TEXT)
    TO rni_rights_authority_writer;
GRANT EXECUTE ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT)
    TO rni_rights_authority_writer;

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
