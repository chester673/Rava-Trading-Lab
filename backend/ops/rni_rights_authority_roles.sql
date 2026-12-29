-- Fail closed on pre-existing role attributes and all existing memberships.
-- Bootstrap must run before any deployment LOGIN is granted membership in these
-- NOLOGIN privilege groups. Membership grants are a separate post-bootstrap DBA step.
DO $$
DECLARE
    v_role_name TEXT;
    v_role RECORD;
BEGIN
    FOR v_role_name IN
        SELECT role_name
        FROM (VALUES
            ('rni_schema_owner'),
            ('rni_translation_writer'),
            ('rni_translation_reader'),
            ('rni_rights_source_reader'),
            ('rni_news_ingestion_writer'),
            ('rni_rights_authority_writer')
        ) AS expected(role_name)
    LOOP
        SELECT oid, rolcanlogin, rolsuper, rolbypassrls,
               rolcreaterole, rolcreatedb, rolreplication
        INTO v_role
        FROM pg_roles
        WHERE rolname = v_role_name;

        IF FOUND THEN
            IF v_role.rolcanlogin OR v_role.rolsuper OR v_role.rolbypassrls
               OR v_role.rolcreaterole OR v_role.rolcreatedb OR v_role.rolreplication THEN
                RAISE EXCEPTION
                    'unsafe pre-existing RNI privilege role %: elevated role attributes are forbidden',
                    v_role_name
                    USING ERRCODE = '42501';
            END IF;

            IF EXISTS (
                SELECT 1
                FROM pg_auth_members membership
                WHERE membership.roleid = v_role.oid
            ) THEN
                RAISE EXCEPTION
                    'pre-existing membership in RNI privilege role % is forbidden during bootstrap',
                    v_role_name
                    USING ERRCODE = '42501';
            END IF;

            IF EXISTS (
                SELECT 1
                FROM pg_auth_members membership
                WHERE membership.member = v_role.oid
            ) THEN
                RAISE EXCEPTION
                    'RNI privilege role % must not be a member of another role',
                    v_role_name
                    USING ERRCODE = '42501';
            END IF;
        END IF;
    END LOOP;
END;
$$;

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
GRANT INSERT ON TABLE public.rni_security_audit_events TO rni_schema_owner;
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
ALTER FUNCTION public.rni_append_security_audit_rejection_v1(UUID,TEXT,TEXT,INTEGER,TEXT,TEXT,TEXT)
    OWNER TO rni_schema_owner;
REVOKE CREATE ON SCHEMA public FROM rni_schema_owner;

GRANT USAGE ON SCHEMA public TO rni_rights_authority_writer;
REVOKE ALL PRIVILEGES ON TABLE public.rni_rights_decisions,
    public.rni_rights_decision_current, public.rni_rights_decision_events,
    public.rni_news_translations, public.rni_translation_permits,
    public.rni_translation_provider_operations,
    public.rni_security_audit_events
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
REVOKE ALL ON FUNCTION public.rni_append_security_audit_rejection_v1(UUID,TEXT,TEXT,INTEGER,TEXT,TEXT,TEXT)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rni_append_security_audit_rejection_v1(UUID,TEXT,TEXT,INTEGER,TEXT,TEXT,TEXT)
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
-- Only after BOTH role-bootstrap scripts have completed successfully may a DBA
-- create a dedicated Rights Authority source-reader LOGIN and grant this role.
