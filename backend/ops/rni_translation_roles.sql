-- Fail closed on pre-existing role attributes and unsafe membership topology.
-- Group roles must be NOLOGIN and have no elevated PostgreSQL role attributes.
-- Their members must be dedicated, non-privileged LOGIN roles only; group-to-group
-- nesting and membership administration are rejected before any grants change.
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
                JOIN pg_roles member_role ON member_role.oid = membership.member
                WHERE membership.roleid = v_role.oid
                  AND (
                      NOT member_role.rolcanlogin
                      OR member_role.rolsuper
                      OR member_role.rolbypassrls
                      OR member_role.rolcreaterole
                      OR member_role.rolcreatedb
                      OR member_role.rolreplication
                      OR membership.admin_option
                  )
            ) THEN
                RAISE EXCEPTION
                    'unsafe or unexpected member of RNI privilege role %',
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

-- Run once as a PostgreSQL DBA after migrations 0013, 0014 and 0015.
-- This is deployment bootstrap, not an application migration.
-- Keep all LOGIN credentials separate; these are NOLOGIN privilege groups.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rni_schema_owner') THEN
        EXECUTE 'CREATE ROLE rni_schema_owner NOLOGIN';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rni_translation_writer') THEN
        EXECUTE 'CREATE ROLE rni_translation_writer NOLOGIN';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rni_translation_reader') THEN
        EXECUTE 'CREATE ROLE rni_translation_reader NOLOGIN';
    END IF;
END;
$$;

-- PostgreSQL requires CREATE on the containing schema during ownership transfer.
-- Keep the privilege limited to this bootstrap statement and revoke it immediately.
GRANT USAGE, CREATE ON SCHEMA public TO rni_schema_owner;
ALTER TABLE public.rni_news_translations OWNER TO rni_schema_owner;
ALTER TABLE public.rni_translation_provider_operations OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_track_translation_provider_operation_v1() OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) OWNER TO rni_schema_owner;
ALTER FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) OWNER TO rni_schema_owner;
REVOKE CREATE ON SCHEMA public FROM rni_schema_owner;

REVOKE ALL PRIVILEGES ON TABLE public.rni_news_translations
    FROM PUBLIC, rni_translation_writer, rni_translation_reader;
REVOKE ALL PRIVILEGES ON TABLE public.rni_translation_permits,
    public.rni_translation_provider_operations
    FROM PUBLIC, rni_translation_writer, rni_translation_reader;
GRANT USAGE ON SCHEMA public TO rni_translation_writer, rni_translation_reader;

-- Only the isolated translation-writer service receives this role.
-- Its repository verifies the DSSE signature and exact revision scope before INSERT.
GRANT SELECT ON TABLE public.rni_news_translations TO rni_translation_writer;
GRANT EXECUTE ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT)
    TO rni_translation_writer;
GRANT EXECUTE ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT)
    TO rni_translation_writer;
GRANT EXECUTE ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT)
    TO rni_translation_writer;
GRANT EXECUTE ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT)
    TO rni_translation_writer;

-- The read-only API cannot select the private attestation column.
GRANT SELECT (
    translation_id,
    provider_id,
    provider_item_id,
    source_revision,
    source_contract_version,
    source_title_hash,
    source_body_hash,
    source_text_hash,
    source_language,
    target_language,
    translated_title,
    translated_body,
    title_quality_status,
    body_quality_status,
    title_review_status,
    body_review_status,
    translated_text,
    engine_id,
    engine_version,
    glossary_version,
    translated_at,
    quality_status,
    review_status,
    revision,
    supersedes_translation_id
) ON TABLE public.rni_news_translations TO rni_translation_reader;

-- Intentionally do not grant UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER
-- to either runtime role. Do not make either runtime login a table owner,
-- schema owner, superuser, or member of the other runtime role.
--
-- After creating separate deployment LOGIN roles, a DBA may grant membership:
-- GRANT rni_translation_writer TO <dedicated_writer_login>;
-- GRANT rni_translation_reader TO <read_api_login>;
--
-- A dedicated migration login may be granted this role for ownership/DDL maintenance:
-- GRANT rni_schema_owner TO <dedicated_migration_login>;
-- For future object creation in public, grant CREATE only for the specific bootstrap
-- window and revoke it immediately afterward. Keep migration credentials separate
-- and offline from both runtime services.
