-- Keep the Rights Authority application role away from direct ledger/projection writes.
-- These narrow SECURITY DEFINER functions atomically maintain decision history,
-- the current-state projection, and their audit events.

CREATE OR REPLACE FUNCTION public.rni_append_rights_decision_v1(
    p_decision_id TEXT,
    p_decision_series_id TEXT,
    p_provider_id TEXT,
    p_provider_item_id TEXT,
    p_source_revision TEXT,
    p_source_contract_version TEXT,
    p_source_title_hash TEXT,
    p_source_body_hash TEXT,
    p_rights_classification JSONB,
    p_scope JSONB,
    p_authorization_document_ref TEXT,
    p_approver_id TEXT,
    p_issued_at TIMESTAMPTZ,
    p_expires_at TIMESTAMPTZ,
    p_recorded_by TEXT,
    p_correlation_id TEXT
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_version INTEGER;
BEGIN
    IF p_decision_id IS NULL OR btrim(p_decision_id) = ''
       OR p_decision_series_id IS NULL OR btrim(p_decision_series_id) = ''
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_contract_version IS DISTINCT FROM 'rni-canonical-source-v1'
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_rights_classification IS NULL OR jsonb_typeof(p_rights_classification) <> 'object'
       OR p_scope IS NULL OR jsonb_typeof(p_scope) <> 'object'
       OR p_authorization_document_ref IS NULL OR btrim(p_authorization_document_ref) = ''
       OR p_approver_id IS NULL OR btrim(p_approver_id) = ''
       OR p_issued_at IS NULL OR p_expires_at IS NULL OR p_expires_at <= p_issued_at
       OR p_recorded_by IS NULL OR btrim(p_recorded_by) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = '' THEN
        RAISE EXCEPTION 'invalid rights decision append request' USING ERRCODE = '22023';
    END IF;

    IF p_rights_classification <> jsonb_build_object(
        'collection', p_rights_classification->>'collection',
        'storage', p_rights_classification->>'storage',
        'internal_research', p_rights_classification->>'internal_research',
        'translation', p_rights_classification->>'translation',
        'display', p_rights_classification->>'display',
        'redistribution', p_rights_classification->>'redistribution'
    )
       OR p_rights_classification->>'collection' <> 'permitted'
       OR p_rights_classification->>'storage' <> 'permitted'
       OR p_rights_classification->>'internal_research' <> 'permitted'
       OR p_rights_classification->>'translation' <> 'permitted'
       OR p_rights_classification->>'display' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_rights_classification->>'redistribution' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_rights_classification->>'collection' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_rights_classification->>'storage' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_rights_classification->>'internal_research' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_rights_classification->>'translation' NOT IN ('permitted','prohibited','limited','unknown','unverified')
       OR p_scope <> jsonb_build_object(
            'action', p_scope->>'action',
            'target_language', p_scope->>'target_language'
       )
       OR p_scope->>'action' <> 'translate'
       OR p_scope->>'target_language' IS NULL
       OR btrim(p_scope->>'target_language') = '' THEN
        RAISE EXCEPTION 'rights decision contains invalid rights or scope' USING ERRCODE = '22023';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(p_decision_series_id, 0));
    SELECT d.decision_version + 1
      INTO v_version
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_series_id = p_decision_series_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        v_version := 1;
    END IF;

    INSERT INTO public.rni_rights_decisions (
        decision_id, decision_series_id, decision_version, provider_id, provider_item_id,
        source_revision, source_contract_version, source_title_hash, source_body_hash,
        rights_classification, scope, authorization_document_ref, approver_id,
        issued_at, expires_at, recorded_by, correlation_id
    ) VALUES (
        p_decision_id, p_decision_series_id, v_version, p_provider_id, p_provider_item_id,
        p_source_revision, p_source_contract_version, p_source_title_hash, p_source_body_hash,
        p_rights_classification, p_scope, p_authorization_document_ref, p_approver_id,
        p_issued_at, p_expires_at, p_recorded_by, p_correlation_id
    );

    INSERT INTO public.rni_rights_decision_current (
        decision_series_id, decision_id, state
    ) VALUES (p_decision_series_id, p_decision_id, 'approved')
    ON CONFLICT (decision_series_id) DO UPDATE SET
        decision_id = EXCLUDED.decision_id,
        state = 'approved',
        updated_at = clock_timestamp();

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id
    ) VALUES (
        p_decision_id, v_version,
        CASE WHEN v_version = 1 THEN 'approved' ELSE 'revised' END,
        p_recorded_by, 'decision_version_recorded', p_correlation_id
    );
    RETURN v_version;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_revoke_rights_decision_v1(
    p_decision_id TEXT,
    p_decision_version INTEGER,
    p_actor_id TEXT,
    p_reason_code TEXT,
    p_correlation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
BEGIN
    IF p_decision_id IS NULL OR btrim(p_decision_id) = ''
       OR p_decision_version IS NULL OR p_decision_version < 1
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_reason_code IS NULL OR btrim(p_reason_code) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = '' THEN
        RAISE EXCEPTION 'invalid rights decision revocation request' USING ERRCODE = '22023';
    END IF;

    UPDATE public.rni_rights_decision_current AS c
       SET state = 'revoked', updated_at = clock_timestamp()
     WHERE c.decision_id = p_decision_id
       AND c.state = 'approved'
       AND EXISTS (
           SELECT 1 FROM public.rni_rights_decisions AS d
            WHERE d.decision_id = c.decision_id
              AND d.decision_version = p_decision_version
       );
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id,
        reason_code, correlation_id
    ) VALUES (
        p_decision_id, p_decision_version, 'revoked',
        p_actor_id, p_reason_code, p_correlation_id
    );
    RETURN TRUE;
END;
$fn$;

REVOKE ALL ON FUNCTION public.rni_append_rights_decision_v1(
    TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT
) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_revoke_rights_decision_v1(TEXT,INTEGER,TEXT,TEXT,TEXT) FROM PUBLIC;
