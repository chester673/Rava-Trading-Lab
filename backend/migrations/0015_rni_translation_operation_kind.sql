-- Signed operation-kind v2 enforcement. Legacy permits/ledger rows remain NULL
-- and are deliberately unusable for new dispatch or finalization.
ALTER TABLE public.rni_translation_permits
    ADD COLUMN IF NOT EXISTS operation_kind TEXT
    CHECK (operation_kind IS NULL OR operation_kind IN ('provider_translation','human_correction'));
ALTER TABLE public.rni_translation_provider_operations
    ADD COLUMN IF NOT EXISTS operation_kind TEXT
    CHECK (operation_kind IS NULL OR operation_kind IN ('provider_translation','human_correction'));

CREATE OR REPLACE FUNCTION public.rni_guard_translation_permit_update()
RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    IF ROW(
        NEW.permit_id, NEW.decision_id, NEW.decision_version, NEW.operation_id,
        NEW.provider_id, NEW.provider_item_id, NEW.source_revision,
        NEW.source_contract_version, NEW.source_title_hash, NEW.source_body_hash,
        NEW.target_language, NEW.operation_kind, NEW.attestation_sha256, NEW.signer_key_id,
        NEW.attestation_envelope, NEW.issued_at, NEW.expires_at
    ) IS DISTINCT FROM ROW(
        OLD.permit_id, OLD.decision_id, OLD.decision_version, OLD.operation_id,
        OLD.provider_id, OLD.provider_item_id, OLD.source_revision,
        OLD.source_contract_version, OLD.source_title_hash, OLD.source_body_hash,
        OLD.target_language, OLD.operation_kind, OLD.attestation_sha256, OLD.signer_key_id,
        OLD.attestation_envelope, OLD.issued_at, OLD.expires_at
    ) THEN
        RAISE EXCEPTION 'translation permit identity and evidence are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NOT (
        (OLD.state = 'issued' AND NEW.state = 'consumed'
         AND NEW.consumed_at IS NOT NULL AND NEW.finalized_at IS NULL AND NEW.translation_id IS NULL)
        OR
        (OLD.state = 'consumed' AND NEW.state = 'finalized'
         AND NEW.consumed_at = OLD.consumed_at AND NEW.finalized_at IS NOT NULL
         AND NEW.translation_id IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'invalid translation permit state transition'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$fn$;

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
SET search_path = pg_catalog, public, pg_temp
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
       OR p_issued_at IS NULL OR p_issued_at > clock_timestamp()
       OR p_expires_at IS NULL OR p_expires_at <= clock_timestamp()
       OR p_expires_at <= p_issued_at
       OR p_recorded_by IS NULL OR btrim(p_recorded_by) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = '' THEN
        RAISE EXCEPTION 'invalid rights decision append request' USING ERRCODE = '22023';
    END IF;

    IF (SELECT count(*) FROM jsonb_object_keys(p_rights_classification)) <> 6
       OR NOT (p_rights_classification ?& ARRAY[
           'collection','storage','internal_research','translation','display','redistribution'
       ])
       OR EXISTS (
           SELECT 1 FROM jsonb_each_text(p_rights_classification) AS right_entry(key, value)
            WHERE NOT COALESCE(
                right_entry.value = ANY(ARRAY[
                    'permitted','prohibited','limited','unknown','unverified'
                ]),
                FALSE
            )
       )
       OR p_rights_classification->>'collection' IS DISTINCT FROM 'permitted'
       OR p_rights_classification->>'storage' IS DISTINCT FROM 'permitted'
       OR p_rights_classification->>'internal_research' IS DISTINCT FROM 'permitted'
       OR p_rights_classification->>'translation' IS DISTINCT FROM 'permitted'
       OR (SELECT count(*) FROM jsonb_object_keys(p_scope)) <> 3
       OR NOT (p_scope ?& ARRAY['action','target_language','operation_kind'])
       OR p_scope->>'action' IS DISTINCT FROM 'translate'
       OR p_scope->>'operation_kind' IS NULL
       OR p_scope->>'operation_kind' NOT IN ('provider_translation','human_correction')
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

CREATE OR REPLACE FUNCTION public.rni_issue_translation_permit(
    p_permit_id UUID, p_decision_id TEXT, p_operation_id TEXT,
    p_provider_id TEXT, p_provider_item_id TEXT, p_source_revision TEXT,
    p_source_title_hash TEXT, p_source_body_hash TEXT, p_target_language TEXT,
    p_operation_kind TEXT, p_attestation_sha256 TEXT, p_signer_key_id TEXT, p_attestation_envelope JSONB,
    p_ttl_seconds INTEGER, p_actor_id TEXT, p_correlation_id TEXT
)
RETURNS TABLE(permit_id UUID, decision_version INTEGER, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $fn$
DECLARE
    v_decision RECORD;
    v_existing public.rni_translation_permits%ROWTYPE;
    v_inserted UUID;
    v_max_lifetime INTEGER;
    v_expiry TIMESTAMPTZ;
    v_attestation_statement JSONB;
BEGIN
    IF p_permit_id IS NULL
       OR p_decision_id IS NULL OR btrim(p_decision_id) = ''
       OR p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_operation_kind IS NULL OR p_operation_kind NOT IN ('provider_translation','human_correction')
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_signer_key_id IS NULL OR btrim(p_signer_key_id) = ''
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_attestation_envelope->'signatures'->0->>'keyid' IS DISTINCT FROM p_signer_key_id
       OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = '' THEN
        RAISE EXCEPTION 'invalid translation permit issuance request' USING ERRCODE = '22023';
    END IF;

    v_attestation_statement := convert_from(
        decode(p_attestation_envelope->>'payload', 'base64'), 'UTF8'
    )::JSONB;
    IF v_attestation_statement->>'predicateType' IS DISTINCT FROM
           'https://ravatronix.dev/attestations/news-rights/v2'
       OR v_attestation_statement->'predicate'->>'decision_id' IS DISTINCT FROM p_decision_id
       OR v_attestation_statement->'predicate'->'scope'->>'operation_kind' IS DISTINCT FROM p_operation_kind
       OR v_attestation_statement->'predicate'->'scope'->>'target_language' IS DISTINCT FROM p_target_language THEN
        RAISE EXCEPTION 'signed v2 attestation scope does not match permit request'
            USING ERRCODE = '42501';
    END IF;

    SELECT max_permit_lifetime_seconds INTO v_max_lifetime
      FROM public.rni_rights_authority_policy WHERE singleton = TRUE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rights authority permit policy is not configured' USING ERRCODE = '55000';
    END IF;

    SELECT d.*, c.state AS current_state INTO v_decision
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE d.decision_id = p_decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_decision.current_state <> 'approved'
       OR v_decision.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision is not currently approved' USING ERRCODE = '42501';
    END IF;

    IF v_decision.provider_id <> p_provider_id
       OR v_decision.provider_item_id <> p_provider_item_id
       OR v_decision.source_revision <> p_source_revision
       OR v_decision.source_title_hash <> p_source_title_hash
       OR v_decision.source_body_hash <> p_source_body_hash
       OR v_decision.source_contract_version <> 'rni-canonical-source-v1'
       OR v_decision.scope->>'action' <> 'translate'
       OR v_decision.scope->>'target_language' <> p_target_language
       OR v_decision.scope->>'operation_kind' <> p_operation_kind
       OR v_decision.rights_classification->>'collection' <> 'permitted'
       OR v_decision.rights_classification->>'storage' <> 'permitted'
       OR v_decision.rights_classification->>'internal_research' <> 'permitted'
       OR v_decision.rights_classification->>'translation' <> 'permitted' THEN
        RAISE EXCEPTION 'permit request does not match current rights decision' USING ERRCODE = '42501';
    END IF;

    v_expiry := LEAST(
        clock_timestamp() + make_interval(secs => LEAST(p_ttl_seconds, v_max_lifetime)),
        v_decision.expires_at
    );
    IF v_expiry <= clock_timestamp() THEN
        RAISE EXCEPTION 'no valid permit lifetime remains' USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_translation_permits (
        permit_id, decision_id, decision_version, operation_id,
        provider_id, provider_item_id, source_revision, source_contract_version,
        source_title_hash, source_body_hash, target_language, operation_kind,
        attestation_sha256, signer_key_id, attestation_envelope, state, expires_at
    ) VALUES (
        p_permit_id, p_decision_id, v_decision.decision_version, p_operation_id,
        p_provider_id, p_provider_item_id, p_source_revision, 'rni-canonical-source-v1',
        p_source_title_hash, p_source_body_hash, p_target_language, p_operation_kind,
        p_attestation_sha256, p_signer_key_id, p_attestation_envelope, 'issued', v_expiry
    )
    ON CONFLICT ON CONSTRAINT rni_translation_permits_operation_uq DO NOTHING
    RETURNING public.rni_translation_permits.permit_id INTO v_inserted;

    IF v_inserted IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_translation_permits AS existing_permit
         WHERE existing_permit.decision_id = p_decision_id
           AND existing_permit.decision_version = v_decision.decision_version
           AND existing_permit.operation_id = p_operation_id FOR UPDATE;
        IF v_existing.expires_at <= clock_timestamp()
           OR v_existing.provider_id <> p_provider_id
           OR v_existing.provider_item_id <> p_provider_item_id
           OR v_existing.source_revision <> p_source_revision
           OR v_existing.source_title_hash <> p_source_title_hash
           OR v_existing.source_body_hash <> p_source_body_hash
           OR v_existing.target_language <> p_target_language
           OR v_existing.operation_kind <> p_operation_kind
           OR v_existing.attestation_sha256 <> p_attestation_sha256
           OR v_existing.signer_key_id <> p_signer_key_id
           OR v_existing.attestation_envelope <> p_attestation_envelope THEN
            RAISE EXCEPTION 'permit operation id reused with conflicting evidence' USING ERRCODE = '23505';
        END IF;
        RETURN QUERY SELECT v_existing.permit_id, v_existing.decision_version, v_existing.expires_at;
        RETURN;
    END IF;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        p_decision_id, v_decision.decision_version, 'permit_issued', p_actor_id,
        'translation_permit_issued', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id,
                           'attestation_sha256', p_attestation_sha256)
    );
    RETURN QUERY SELECT p_permit_id, v_decision.decision_version, v_expiry;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_consume_translation_permit(
    p_permit_id UUID, p_operation_id TEXT, p_provider_id TEXT, p_provider_item_id TEXT,
    p_source_revision TEXT, p_source_title_hash TEXT, p_source_body_hash TEXT,
    p_target_language TEXT, p_operation_kind TEXT, p_attestation_sha256 TEXT, p_attestation_envelope JSONB,
    p_actor_id TEXT, p_correlation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
    v_attestation_statement JSONB;
BEGIN
    SELECT * INTO v_permit FROM public.rni_translation_permits WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    SELECT c.state AS current_state, d.expires_at, d.decision_version INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id FOR UPDATE;

    v_attestation_statement := convert_from(
        decode(p_attestation_envelope->>'payload', 'base64'), 'UTF8'
    )::JSONB;
    IF v_attestation_statement->>'predicateType' IS DISTINCT FROM
           'https://ravatronix.dev/attestations/news-rights/v2'
       OR v_attestation_statement->'predicate'->>'decision_id' IS DISTINCT FROM v_permit.decision_id
       OR v_attestation_statement->'predicate'->'scope'->>'operation_kind' IS DISTINCT FROM p_operation_kind
       OR v_attestation_statement->'predicate'->'scope'->>'target_language' IS DISTINCT FROM p_target_language THEN
        RAISE EXCEPTION 'signed v2 attestation scope does not match consumed permit'
            USING ERRCODE = '42501';
    END IF;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_operation_kind IS NULL OR p_operation_kind NOT IN ('provider_translation','human_correction')
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.provider_id <> p_provider_id
       OR v_permit.provider_item_id <> p_provider_item_id
       OR v_permit.source_revision <> p_source_revision
       OR v_permit.source_title_hash <> p_source_title_hash
       OR v_permit.source_body_hash <> p_source_body_hash
       OR v_permit.target_language <> p_target_language
       OR v_permit.operation_kind <> p_operation_kind
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'permit does not match exact translation operation' USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired' USING ERRCODE = '42501';
    END IF;
    -- TRUE means this call performed the one-time transition. A replay must
    -- never be interpreted by the caller as fresh permission to invoke a provider.
    IF v_permit.state IN ('consumed','finalized') THEN
        RETURN FALSE;
    END IF;
    IF v_permit.state <> 'issued' THEN
        RAISE EXCEPTION 'translation permit is not consumable' USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'consumed', consumed_at = clock_timestamp()
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_consumed',
        p_actor_id, 'translation_permit_consumed', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id)
    );
    RETURN TRUE;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_finalize_translation_permit(
    p_permit_id UUID,
    p_operation_id TEXT,
    p_artifact JSONB,
    p_attestation_sha256 TEXT,
    p_attestation_envelope JSONB,
    p_actor_id TEXT,
    p_correlation_id TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
    v_translation_id UUID;
    v_existing public.rni_news_translations%ROWTYPE;
    v_quality_status TEXT;
    v_review_status TEXT;
    v_title TEXT;
    v_body TEXT;
    v_revision INTEGER;
    v_supersedes UUID;
    v_operation public.rni_translation_provider_operations%ROWTYPE;
BEGIN
    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    -- Lock order is always current decision first, then permit. Revocation uses
    -- the same current-row lock, so finalize and revoke have a clear serial order.
    SELECT c.state AS current_state, d.expires_at, d.decision_version
      INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired before finalization'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id
     FOR UPDATE;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_artifact IS NULL OR jsonb_typeof(p_artifact) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'finalization evidence does not match issued permit'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired before finalization' USING ERRCODE = '42501';
    END IF;

    IF ARRAY(SELECT jsonb_object_keys(p_artifact) ORDER BY 1) IS DISTINCT FROM ARRAY[
        'body_quality_status','body_review_status','engine_id','engine_version',
        'glossary_version','idempotency_key','provider_id','provider_item_id',
        'reviewer_id','revision','source_body_hash','source_contract_version',
        'source_id','source_language','source_revision','source_title_hash',
        'supersedes_translation_id','target_language','title_quality_status',
        'title_review_status','translated_at','translated_body','translated_title',
        'translation_id'
    ]::TEXT[] THEN
        RAISE EXCEPTION 'translation artifact fields are incomplete or unexpected'
            USING ERRCODE = '22023';
    END IF;

    IF p_artifact->>'idempotency_key' IS DISTINCT FROM p_operation_id
       OR p_artifact->>'provider_id' IS DISTINCT FROM v_permit.provider_id
       OR p_artifact->>'provider_item_id' IS DISTINCT FROM v_permit.provider_item_id
       OR p_artifact->>'source_revision' IS DISTINCT FROM v_permit.source_revision
       OR p_artifact->>'source_contract_version' IS DISTINCT FROM v_permit.source_contract_version
       OR p_artifact->>'source_title_hash' IS DISTINCT FROM v_permit.source_title_hash
       OR p_artifact->>'source_body_hash' IS DISTINCT FROM v_permit.source_body_hash
       OR p_artifact->>'target_language' IS DISTINCT FROM v_permit.target_language
       OR p_artifact->>'source_id' IS DISTINCT FROM
            (v_permit.provider_id || ':' || v_permit.provider_item_id)
       OR jsonb_typeof(p_artifact->'translated_title') NOT IN ('string','null')
       OR jsonb_typeof(p_artifact->'translated_body') NOT IN ('string','null')
       OR p_artifact->>'source_language' IS NULL
       OR btrim(p_artifact->>'source_language') = ''
       OR p_artifact->>'engine_id' IS NULL OR btrim(p_artifact->>'engine_id') = ''
       OR p_artifact->>'engine_version' IS NULL OR btrim(p_artifact->>'engine_version') = ''
       OR p_artifact->>'glossary_version' IS NULL OR btrim(p_artifact->>'glossary_version') = ''
       OR p_artifact->>'translated_at' IS NULL
       OR p_artifact->>'translated_at' !~ '(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR p_artifact->>'translation_id' IS NULL
       OR p_artifact->>'revision' IS NULL THEN
        RAISE EXCEPTION 'invalid translation finalization artifact identity'
            USING ERRCODE = '22023';
    END IF;

    v_title := CASE WHEN p_artifact->'translated_title' = 'null'::jsonb
                    THEN NULL ELSE p_artifact->>'translated_title' END;
    v_body := CASE WHEN p_artifact->'translated_body' = 'null'::jsonb
                   THEN NULL ELSE p_artifact->>'translated_body' END;
    IF (v_title IS NULL) <> (v_body IS NULL)
       OR (v_title IS NOT NULL AND (btrim(v_title) = '' OR btrim(v_body) = '')) THEN
        RAISE EXCEPTION 'translation output must be a complete non-empty title/body pair'
            USING ERRCODE = '22023';
    END IF;

    IF v_title IS NULL THEN
        IF p_artifact->>'title_quality_status' <> 'unavailable'
           OR p_artifact->>'body_quality_status' <> 'unavailable'
           OR p_artifact->>'title_review_status' <> 'pending'
           OR p_artifact->>'body_review_status' <> 'pending' THEN
            RAISE EXCEPTION 'unavailable translation pair has invalid field statuses'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF p_artifact->>'title_quality_status' = 'unavailable'
           OR p_artifact->>'body_quality_status' = 'unavailable' THEN
            RAISE EXCEPTION 'complete translation pair cannot be marked unavailable'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    v_quality_status := CASE
        WHEN p_artifact->>'title_quality_status' = 'unavailable'
         AND p_artifact->>'body_quality_status' = 'unavailable' THEN 'unavailable'
        WHEN p_artifact->>'title_quality_status' = 'integrity_failed'
          OR p_artifact->>'body_quality_status' = 'integrity_failed' THEN 'integrity_failed'
        ELSE 'integrity_passed' END;
    v_review_status := CASE
        WHEN p_artifact->>'title_review_status' = 'human_reviewed'
         AND p_artifact->>'body_review_status' = 'human_reviewed' THEN 'human_reviewed'
        WHEN p_artifact->>'title_review_status' = 'needs_review'
          OR p_artifact->>'body_review_status' = 'needs_review' THEN 'needs_review'
        ELSE 'pending' END;

    v_revision := (p_artifact->>'revision')::INTEGER;
    IF v_revision IS NULL THEN
        RAISE EXCEPTION 'translation revision is required' USING ERRCODE = '22023';
    END IF;
    v_supersedes := NULLIF(p_artifact->>'supersedes_translation_id', '')::UUID;
    IF v_revision < 1
       OR (v_revision = 1 AND v_supersedes IS NOT NULL)
       OR (v_revision > 1 AND v_supersedes IS NULL) THEN
        RAISE EXCEPTION 'invalid translation revision lineage' USING ERRCODE = '23514';
    END IF;

    IF v_supersedes IS NOT NULL THEN
        PERFORM 1
          FROM public.rni_news_translations AS prior
         WHERE prior.translation_id = v_supersedes
           AND prior.source_id = p_artifact->>'source_id'
           AND prior.provider_id = v_permit.provider_id
           AND prior.provider_item_id = v_permit.provider_item_id
           AND prior.source_revision = v_permit.source_revision
           AND prior.source_title_hash = v_permit.source_title_hash
           AND prior.source_body_hash = v_permit.source_body_hash
           AND prior.target_language = v_permit.target_language
           AND prior.revision = v_revision - 1
         FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'translation correction does not supersede the prior exact source revision'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF v_permit.state = 'finalized' THEN
        SELECT * INTO v_existing
          FROM public.rni_news_translations
         WHERE translation_id = v_permit.translation_id;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.idempotency_key <> p_operation_id
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'finalized permit replay conflicts with stored artifact'
                USING ERRCODE = '23505';
        END IF;
        RETURN v_existing.translation_id;
    END IF;

    IF v_permit.state <> 'consumed' THEN
        RAISE EXCEPTION 'translation permit must be consumed before finalization'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.operation_kind IS NULL THEN
        RAISE EXCEPTION 'legacy permit without operation kind cannot be finalized'
            USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_operation
      FROM public.rni_translation_provider_operations
     WHERE permit_id = p_permit_id
     FOR UPDATE;
    IF NOT FOUND OR v_operation.operation_kind IS DISTINCT FROM v_permit.operation_kind THEN
        RAISE EXCEPTION 'operation ledger kind does not match immutable permit kind'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind = 'provider_translation'
       AND v_operation.state <> 'dispatching' THEN
        RAISE EXCEPTION 'provider translation must claim dispatch before finalization'
            USING ERRCODE = '42501';
    ELSIF v_permit.operation_kind = 'human_correction'
       AND (v_operation.state <> 'claimed'
            OR NULLIF(p_artifact->>'reviewer_id','') IS NULL
            OR COALESCE((p_artifact->>'revision')::INTEGER, 0) < 2
            OR NULLIF(p_artifact->>'supersedes_translation_id','') IS NULL
            OR p_artifact->>'engine_id' <> 'human-review') THEN
        RAISE EXCEPTION 'human correction requires reviewer identity and exact predecessor lineage'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_news_translations (
        translation_id, idempotency_key, source_id, provider_id, provider_item_id,
        source_revision, source_text_hash, source_language, target_language,
        translated_text, engine_id, engine_version, glossary_version, translated_at,
        quality_status, review_status, revision, supersedes_translation_id,
        reviewer_id, rights_attestation, source_contract_version,
        source_title_hash, source_body_hash, translated_title, translated_body,
        title_quality_status, body_quality_status, title_review_status, body_review_status
    ) VALUES (
        (p_artifact->>'translation_id')::UUID, p_operation_id,
        p_artifact->>'source_id', v_permit.provider_id, v_permit.provider_item_id,
        v_permit.source_revision, NULL, p_artifact->>'source_language',
        v_permit.target_language, NULL, p_artifact->>'engine_id',
        p_artifact->>'engine_version', p_artifact->>'glossary_version',
        (p_artifact->>'translated_at')::TIMESTAMPTZ,
        v_quality_status, v_review_status, v_revision, v_supersedes,
        NULLIF(p_artifact->>'reviewer_id',''), v_permit.attestation_envelope,
        v_permit.source_contract_version, v_permit.source_title_hash,
        v_permit.source_body_hash, v_title, v_body,
        p_artifact->>'title_quality_status', p_artifact->>'body_quality_status',
        p_artifact->>'title_review_status', p_artifact->>'body_review_status'
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING translation_id INTO v_translation_id;

    IF v_translation_id IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_news_translations
         WHERE idempotency_key = p_operation_id FOR UPDATE;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.quality_status <> v_quality_status
           OR v_existing.review_status <> v_review_status
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'translation idempotency key reused with conflicting artifact'
                USING ERRCODE = '23505';
        END IF;
        v_translation_id := v_existing.translation_id;
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'finalized', finalized_at = clock_timestamp(),
           translation_id = v_translation_id
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_finalized',
        p_actor_id, 'translation_permit_finalized', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'translation_id', v_translation_id,
                           'operation_id', p_operation_id)
    );
    RETURN v_translation_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_track_translation_provider_operation_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF OLD.state = 'issued' AND NEW.state = 'consumed' THEN
        INSERT INTO public.rni_translation_provider_operations (
            operation_id, permit_id, provider_id, provider_item_id, source_revision,
            source_title_hash, source_body_hash, target_language, operation_kind, state
        ) VALUES (
            NEW.operation_id, NEW.permit_id, NEW.provider_id, NEW.provider_item_id,
            NEW.source_revision, NEW.source_title_hash, NEW.source_body_hash,
            NEW.target_language, NEW.operation_kind, 'claimed'
        );
    ELSIF OLD.state = 'consumed' AND NEW.state = 'finalized' THEN
        UPDATE public.rni_translation_provider_operations
           SET state = 'finalized',
               finalized_translation_id = NEW.translation_id,
               updated_at = clock_timestamp()
         WHERE permit_id = NEW.permit_id
           AND operation_id = NEW.operation_id
           AND operation_kind = NEW.operation_kind
           AND ((NEW.operation_kind = 'provider_translation' AND state = 'dispatching')
             OR (NEW.operation_kind = 'human_correction' AND state = 'claimed'));
        IF NOT FOUND THEN
            RAISE EXCEPTION 'provider operation ledger entry missing during finalization'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_mark_translation_provider_dispatch_v1(
    p_operation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit_id UUID;
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;

    SELECT o.permit_id INTO v_permit_id
      FROM public.rni_translation_provider_operations AS o
     WHERE o.operation_id = p_operation_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Keep the global lock order: current decision, then permit, then operation.
    SELECT c.state AS current_state, d.expires_at,
           d.decision_version AS current_version,
           p.decision_version AS permit_version
      INTO v_current
      FROM public.rni_translation_permits AS p
      JOIN public.rni_rights_decision_current AS c
        ON c.decision_id = p.decision_id
      JOIN public.rni_rights_decisions AS d
        ON d.decision_id = c.decision_id
     WHERE p.permit_id = v_permit_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'current rights decision is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_current.current_state <> 'approved'
       OR v_current.current_version IS DISTINCT FROM v_current.permit_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision revoked, superseded or expired before provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = v_permit_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit disappeared before provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind IS DISTINCT FROM 'provider_translation'
       OR v_permit.state <> 'consumed'
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'consumed translation permit is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_provider_operations
       SET state = 'dispatching', updated_at = clock_timestamp()
     WHERE operation_id = p_operation_id
       AND permit_id = v_permit_id
       AND state = 'claimed';
    RETURN FOUND;
END;
$fn$;

DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT);

CREATE OR REPLACE FUNCTION public.rni_get_translation_provider_operation_v1(
    p_operation_id TEXT
)
RETURNS TABLE (
    operation_id TEXT,
    permit_id UUID,
    provider_id TEXT,
    provider_item_id TEXT,
    source_revision TEXT,
    source_title_hash TEXT,
    source_body_hash TEXT,
    target_language TEXT,
    operation_kind TEXT,
    state TEXT,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    finalized_translation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT o.operation_id, o.permit_id, o.provider_id, o.provider_item_id,
               o.source_revision, o.source_title_hash, o.source_body_hash,
               o.target_language, o.operation_kind, o.state, o.created_at, o.updated_at,
               o.finalized_translation_id
          FROM public.rni_translation_provider_operations AS o
         WHERE o.operation_id = p_operation_id;
END;
$fn$;


DROP FUNCTION IF EXISTS public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT);
DROP FUNCTION IF EXISTS public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT);

REVOKE ALL ON FUNCTION public.rni_append_rights_decision_v1(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) FROM PUBLIC;
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_operation_kind NOT IN ('provider_translation','human_correction')
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.provider_id <> p_provider_id
       OR v_permit.provider_item_id <> p_provider_item_id
       OR v_permit.source_revision <> p_source_revision
       OR v_permit.source_title_hash <> p_source_title_hash
       OR v_permit.source_body_hash <> p_source_body_hash
       OR v_permit.target_language <> p_target_language
       OR v_permit.operation_kind <> p_operation_kind
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'permit does not match exact translation operation' USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired' USING ERRCODE = '42501';
    END IF;
    -- TRUE means this call performed the one-time transition. A replay must
    -- never be interpreted by the caller as fresh permission to invoke a provider.
    IF v_permit.state IN ('consumed','finalized') THEN
        RETURN FALSE;
    END IF;
    IF v_permit.state <> 'issued' THEN
        RAISE EXCEPTION 'translation permit is not consumable' USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'consumed', consumed_at = clock_timestamp()
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_consumed',
        p_actor_id, 'translation_permit_consumed', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id)
    );
    RETURN TRUE;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_finalize_translation_permit(
    p_permit_id UUID,
    p_operation_id TEXT,
    p_artifact JSONB,
    p_attestation_sha256 TEXT,
    p_attestation_envelope JSONB,
    p_actor_id TEXT,
    p_correlation_id TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
    v_translation_id UUID;
    v_existing public.rni_news_translations%ROWTYPE;
    v_quality_status TEXT;
    v_review_status TEXT;
    v_title TEXT;
    v_body TEXT;
    v_revision INTEGER;
    v_supersedes UUID;
    v_operation public.rni_translation_provider_operations%ROWTYPE;
BEGIN
    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    -- Lock order is always current decision first, then permit. Revocation uses
    -- the same current-row lock, so finalize and revoke have a clear serial order.
    SELECT c.state AS current_state, d.expires_at, d.decision_version
      INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired before finalization'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id
     FOR UPDATE;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_artifact IS NULL OR jsonb_typeof(p_artifact) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'finalization evidence does not match issued permit'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired before finalization' USING ERRCODE = '42501';
    END IF;

    IF ARRAY(SELECT jsonb_object_keys(p_artifact) ORDER BY 1) IS DISTINCT FROM ARRAY[
        'body_quality_status','body_review_status','engine_id','engine_version',
        'glossary_version','idempotency_key','provider_id','provider_item_id',
        'reviewer_id','revision','source_body_hash','source_contract_version',
        'source_id','source_language','source_revision','source_title_hash',
        'supersedes_translation_id','target_language','title_quality_status',
        'title_review_status','translated_at','translated_body','translated_title',
        'translation_id'
    ]::TEXT[] THEN
        RAISE EXCEPTION 'translation artifact fields are incomplete or unexpected'
            USING ERRCODE = '22023';
    END IF;

    IF p_artifact->>'idempotency_key' IS DISTINCT FROM p_operation_id
       OR p_artifact->>'provider_id' IS DISTINCT FROM v_permit.provider_id
       OR p_artifact->>'provider_item_id' IS DISTINCT FROM v_permit.provider_item_id
       OR p_artifact->>'source_revision' IS DISTINCT FROM v_permit.source_revision
       OR p_artifact->>'source_contract_version' IS DISTINCT FROM v_permit.source_contract_version
       OR p_artifact->>'source_title_hash' IS DISTINCT FROM v_permit.source_title_hash
       OR p_artifact->>'source_body_hash' IS DISTINCT FROM v_permit.source_body_hash
       OR p_artifact->>'target_language' IS DISTINCT FROM v_permit.target_language
       OR p_artifact->>'source_id' IS DISTINCT FROM
            (v_permit.provider_id || ':' || v_permit.provider_item_id)
       OR jsonb_typeof(p_artifact->'translated_title') NOT IN ('string','null')
       OR jsonb_typeof(p_artifact->'translated_body') NOT IN ('string','null')
       OR p_artifact->>'source_language' IS NULL
       OR btrim(p_artifact->>'source_language') = ''
       OR p_artifact->>'engine_id' IS NULL OR btrim(p_artifact->>'engine_id') = ''
       OR p_artifact->>'engine_version' IS NULL OR btrim(p_artifact->>'engine_version') = ''
       OR p_artifact->>'glossary_version' IS NULL OR btrim(p_artifact->>'glossary_version') = ''
       OR p_artifact->>'translated_at' IS NULL
       OR p_artifact->>'translated_at' !~ '(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR p_artifact->>'translation_id' IS NULL
       OR p_artifact->>'revision' IS NULL THEN
        RAISE EXCEPTION 'invalid translation finalization artifact identity'
            USING ERRCODE = '22023';
    END IF;

    v_title := CASE WHEN p_artifact->'translated_title' = 'null'::jsonb
                    THEN NULL ELSE p_artifact->>'translated_title' END;
    v_body := CASE WHEN p_artifact->'translated_body' = 'null'::jsonb
                   THEN NULL ELSE p_artifact->>'translated_body' END;
    IF (v_title IS NULL) <> (v_body IS NULL)
       OR (v_title IS NOT NULL AND (btrim(v_title) = '' OR btrim(v_body) = '')) THEN
        RAISE EXCEPTION 'translation output must be a complete non-empty title/body pair'
            USING ERRCODE = '22023';
    END IF;

    IF v_title IS NULL THEN
        IF p_artifact->>'title_quality_status' <> 'unavailable'
           OR p_artifact->>'body_quality_status' <> 'unavailable'
           OR p_artifact->>'title_review_status' <> 'pending'
           OR p_artifact->>'body_review_status' <> 'pending' THEN
            RAISE EXCEPTION 'unavailable translation pair has invalid field statuses'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF p_artifact->>'title_quality_status' = 'unavailable'
           OR p_artifact->>'body_quality_status' = 'unavailable' THEN
            RAISE EXCEPTION 'complete translation pair cannot be marked unavailable'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    v_quality_status := CASE
        WHEN p_artifact->>'title_quality_status' = 'unavailable'
         AND p_artifact->>'body_quality_status' = 'unavailable' THEN 'unavailable'
        WHEN p_artifact->>'title_quality_status' = 'integrity_failed'
          OR p_artifact->>'body_quality_status' = 'integrity_failed' THEN 'integrity_failed'
        ELSE 'integrity_passed' END;
    v_review_status := CASE
        WHEN p_artifact->>'title_review_status' = 'human_reviewed'
         AND p_artifact->>'body_review_status' = 'human_reviewed' THEN 'human_reviewed'
        WHEN p_artifact->>'title_review_status' = 'needs_review'
          OR p_artifact->>'body_review_status' = 'needs_review' THEN 'needs_review'
        ELSE 'pending' END;

    v_revision := (p_artifact->>'revision')::INTEGER;
    IF v_revision IS NULL THEN
        RAISE EXCEPTION 'translation revision is required' USING ERRCODE = '22023';
    END IF;
    v_supersedes := NULLIF(p_artifact->>'supersedes_translation_id', '')::UUID;
    IF v_revision < 1
       OR (v_revision = 1 AND v_supersedes IS NOT NULL)
       OR (v_revision > 1 AND v_supersedes IS NULL) THEN
        RAISE EXCEPTION 'invalid translation revision lineage' USING ERRCODE = '23514';
    END IF;

    IF v_supersedes IS NOT NULL THEN
        PERFORM 1
          FROM public.rni_news_translations AS prior
         WHERE prior.translation_id = v_supersedes
           AND prior.source_id = p_artifact->>'source_id'
           AND prior.provider_id = v_permit.provider_id
           AND prior.provider_item_id = v_permit.provider_item_id
           AND prior.source_revision = v_permit.source_revision
           AND prior.source_title_hash = v_permit.source_title_hash
           AND prior.source_body_hash = v_permit.source_body_hash
           AND prior.target_language = v_permit.target_language
           AND prior.revision = v_revision - 1
         FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'translation correction does not supersede the prior exact source revision'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF v_permit.state = 'finalized' THEN
        SELECT * INTO v_existing
          FROM public.rni_news_translations
         WHERE translation_id = v_permit.translation_id;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.idempotency_key <> p_operation_id
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'finalized permit replay conflicts with stored artifact'
                USING ERRCODE = '23505';
        END IF;
        RETURN v_existing.translation_id;
    END IF;

    IF v_permit.state <> 'consumed' THEN
        RAISE EXCEPTION 'translation permit must be consumed before finalization'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.operation_kind IS NULL THEN
        RAISE EXCEPTION 'legacy permit without operation kind cannot be finalized'
            USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_operation
      FROM public.rni_translation_provider_operations
     WHERE permit_id = p_permit_id
     FOR UPDATE;
    IF NOT FOUND OR v_operation.operation_kind IS DISTINCT FROM v_permit.operation_kind THEN
        RAISE EXCEPTION 'operation ledger kind does not match immutable permit kind'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind = 'provider_translation'
       AND v_operation.state <> 'dispatching' THEN
        RAISE EXCEPTION 'provider translation must claim dispatch before finalization'
            USING ERRCODE = '42501';
    ELSIF v_permit.operation_kind = 'human_correction'
       AND (v_operation.state <> 'claimed'
            OR NULLIF(p_artifact->>'reviewer_id','') IS NULL
            OR COALESCE((p_artifact->>'revision')::INTEGER, 0) < 2
            OR NULLIF(p_artifact->>'supersedes_translation_id','') IS NULL
            OR p_artifact->>'engine_id' <> 'human-review') THEN
        RAISE EXCEPTION 'human correction requires reviewer identity and exact predecessor lineage'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_news_translations (
        translation_id, idempotency_key, source_id, provider_id, provider_item_id,
        source_revision, source_text_hash, source_language, target_language,
        translated_text, engine_id, engine_version, glossary_version, translated_at,
        quality_status, review_status, revision, supersedes_translation_id,
        reviewer_id, rights_attestation, source_contract_version,
        source_title_hash, source_body_hash, translated_title, translated_body,
        title_quality_status, body_quality_status, title_review_status, body_review_status
    ) VALUES (
        (p_artifact->>'translation_id')::UUID, p_operation_id,
        p_artifact->>'source_id', v_permit.provider_id, v_permit.provider_item_id,
        v_permit.source_revision, NULL, p_artifact->>'source_language',
        v_permit.target_language, NULL, p_artifact->>'engine_id',
        p_artifact->>'engine_version', p_artifact->>'glossary_version',
        (p_artifact->>'translated_at')::TIMESTAMPTZ,
        v_quality_status, v_review_status, v_revision, v_supersedes,
        NULLIF(p_artifact->>'reviewer_id',''), v_permit.attestation_envelope,
        v_permit.source_contract_version, v_permit.source_title_hash,
        v_permit.source_body_hash, v_title, v_body,
        p_artifact->>'title_quality_status', p_artifact->>'body_quality_status',
        p_artifact->>'title_review_status', p_artifact->>'body_review_status'
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING translation_id INTO v_translation_id;

    IF v_translation_id IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_news_translations
         WHERE idempotency_key = p_operation_id FOR UPDATE;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.quality_status <> v_quality_status
           OR v_existing.review_status <> v_review_status
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'translation idempotency key reused with conflicting artifact'
                USING ERRCODE = '23505';
        END IF;
        v_translation_id := v_existing.translation_id;
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'finalized', finalized_at = clock_timestamp(),
           translation_id = v_translation_id
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_finalized',
        p_actor_id, 'translation_permit_finalized', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'translation_id', v_translation_id,
                           'operation_id', p_operation_id)
    );
    RETURN v_translation_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_track_translation_provider_operation_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF OLD.state = 'issued' AND NEW.state = 'consumed' THEN
        INSERT INTO public.rni_translation_provider_operations (
            operation_id, permit_id, provider_id, provider_item_id, source_revision,
            source_title_hash, source_body_hash, target_language, operation_kind, state
        ) VALUES (
            NEW.operation_id, NEW.permit_id, NEW.provider_id, NEW.provider_item_id,
            NEW.source_revision, NEW.source_title_hash, NEW.source_body_hash,
            NEW.target_language, NEW.operation_kind, 'claimed'
        );
    ELSIF OLD.state = 'consumed' AND NEW.state = 'finalized' THEN
        UPDATE public.rni_translation_provider_operations
           SET state = 'finalized',
               finalized_translation_id = NEW.translation_id,
               updated_at = clock_timestamp()
         WHERE permit_id = NEW.permit_id
           AND operation_id = NEW.operation_id
           AND operation_kind = NEW.operation_kind
           AND ((NEW.operation_kind = 'provider_translation' AND state = 'dispatching')
             OR (NEW.operation_kind = 'human_correction' AND state = 'claimed'));
        IF NOT FOUND THEN
            RAISE EXCEPTION 'provider operation ledger entry missing during finalization'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_mark_translation_provider_dispatch_v1(
    p_operation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit_id UUID;
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;

    SELECT o.permit_id INTO v_permit_id
      FROM public.rni_translation_provider_operations AS o
     WHERE o.operation_id = p_operation_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Keep the global lock order: current decision, then permit, then operation.
    SELECT c.state AS current_state, d.expires_at,
           d.decision_version AS current_version,
           p.decision_version AS permit_version
      INTO v_current
      FROM public.rni_translation_permits AS p
      JOIN public.rni_rights_decision_current AS c
        ON c.decision_id = p.decision_id
      JOIN public.rni_rights_decisions AS d
        ON d.decision_id = c.decision_id
     WHERE p.permit_id = v_permit_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'current rights decision is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_current.current_state <> 'approved'
       OR v_current.current_version IS DISTINCT FROM v_current.permit_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision revoked, superseded or expired before provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = v_permit_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit disappeared before provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind IS DISTINCT FROM 'provider_translation'
       OR v_permit.state <> 'consumed'
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'consumed translation permit is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_provider_operations
       SET state = 'dispatching', updated_at = clock_timestamp()
     WHERE operation_id = p_operation_id
       AND permit_id = v_permit_id
       AND state = 'claimed';
    RETURN FOUND;
END;
$fn$;

DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT);

CREATE OR REPLACE FUNCTION public.rni_get_translation_provider_operation_v1(
    p_operation_id TEXT
)
RETURNS TABLE (
    operation_id TEXT,
    permit_id UUID,
    provider_id TEXT,
    provider_item_id TEXT,
    source_revision TEXT,
    source_title_hash TEXT,
    source_body_hash TEXT,
    target_language TEXT,
    operation_kind TEXT,
    state TEXT,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    finalized_translation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT o.operation_id, o.permit_id, o.provider_id, o.provider_item_id,
               o.source_revision, o.source_title_hash, o.source_body_hash,
               o.target_language, o.operation_kind, o.state, o.created_at, o.updated_at,
               o.finalized_translation_id
          FROM public.rni_translation_provider_operations AS o
         WHERE o.operation_id = p_operation_id;
END;
$fn$;


DROP FUNCTION IF EXISTS public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT);
DROP FUNCTION IF EXISTS public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT);

REVOKE ALL ON FUNCTION public.rni_append_rights_decision_v1(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) FROM PUBLIC;
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_operation_kind NOT IN ('provider_translation','human_correction')
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.provider_id <> p_provider_id
       OR v_permit.provider_item_id <> p_provider_item_id
       OR v_permit.source_revision <> p_source_revision
       OR v_permit.source_title_hash <> p_source_title_hash
       OR v_permit.source_body_hash <> p_source_body_hash
       OR v_permit.target_language <> p_target_language
       OR v_permit.operation_kind <> p_operation_kind
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'permit does not match exact translation operation' USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired' USING ERRCODE = '42501';
    END IF;
    -- TRUE means this call performed the one-time transition. A replay must
    -- never be interpreted by the caller as fresh permission to invoke a provider.
    IF v_permit.state IN ('consumed','finalized') THEN
        RETURN FALSE;
    END IF;
    IF v_permit.state <> 'issued' THEN
        RAISE EXCEPTION 'translation permit is not consumable' USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'consumed', consumed_at = clock_timestamp()
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_consumed',
        p_actor_id, 'translation_permit_consumed', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id)
    );
    RETURN TRUE;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_finalize_translation_permit(
    p_permit_id UUID,
    p_operation_id TEXT,
    p_artifact JSONB,
    p_attestation_sha256 TEXT,
    p_attestation_envelope JSONB,
    p_actor_id TEXT,
    p_correlation_id TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
    v_translation_id UUID;
    v_existing public.rni_news_translations%ROWTYPE;
    v_quality_status TEXT;
    v_review_status TEXT;
    v_title TEXT;
    v_body TEXT;
    v_revision INTEGER;
    v_supersedes UUID;
    v_operation public.rni_translation_provider_operations%ROWTYPE;
BEGIN
    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    -- Lock order is always current decision first, then permit. Revocation uses
    -- the same current-row lock, so finalize and revoke have a clear serial order.
    SELECT c.state AS current_state, d.expires_at, d.decision_version
      INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired before finalization'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id
     FOR UPDATE;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_artifact IS NULL OR jsonb_typeof(p_artifact) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'finalization evidence does not match issued permit'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired before finalization' USING ERRCODE = '42501';
    END IF;

    IF ARRAY(SELECT jsonb_object_keys(p_artifact) ORDER BY 1) IS DISTINCT FROM ARRAY[
        'body_quality_status','body_review_status','engine_id','engine_version',
        'glossary_version','idempotency_key','provider_id','provider_item_id',
        'reviewer_id','revision','source_body_hash','source_contract_version',
        'source_id','source_language','source_revision','source_title_hash',
        'supersedes_translation_id','target_language','title_quality_status',
        'title_review_status','translated_at','translated_body','translated_title',
        'translation_id'
    ]::TEXT[] THEN
        RAISE EXCEPTION 'translation artifact fields are incomplete or unexpected'
            USING ERRCODE = '22023';
    END IF;

    IF p_artifact->>'idempotency_key' IS DISTINCT FROM p_operation_id
       OR p_artifact->>'provider_id' IS DISTINCT FROM v_permit.provider_id
       OR p_artifact->>'provider_item_id' IS DISTINCT FROM v_permit.provider_item_id
       OR p_artifact->>'source_revision' IS DISTINCT FROM v_permit.source_revision
       OR p_artifact->>'source_contract_version' IS DISTINCT FROM v_permit.source_contract_version
       OR p_artifact->>'source_title_hash' IS DISTINCT FROM v_permit.source_title_hash
       OR p_artifact->>'source_body_hash' IS DISTINCT FROM v_permit.source_body_hash
       OR p_artifact->>'target_language' IS DISTINCT FROM v_permit.target_language
       OR p_artifact->>'source_id' IS DISTINCT FROM
            (v_permit.provider_id || ':' || v_permit.provider_item_id)
       OR jsonb_typeof(p_artifact->'translated_title') NOT IN ('string','null')
       OR jsonb_typeof(p_artifact->'translated_body') NOT IN ('string','null')
       OR p_artifact->>'source_language' IS NULL
       OR btrim(p_artifact->>'source_language') = ''
       OR p_artifact->>'engine_id' IS NULL OR btrim(p_artifact->>'engine_id') = ''
       OR p_artifact->>'engine_version' IS NULL OR btrim(p_artifact->>'engine_version') = ''
       OR p_artifact->>'glossary_version' IS NULL OR btrim(p_artifact->>'glossary_version') = ''
       OR p_artifact->>'translated_at' IS NULL
       OR p_artifact->>'translated_at' !~ '(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR p_artifact->>'translation_id' IS NULL
       OR p_artifact->>'revision' IS NULL THEN
        RAISE EXCEPTION 'invalid translation finalization artifact identity'
            USING ERRCODE = '22023';
    END IF;

    v_title := CASE WHEN p_artifact->'translated_title' = 'null'::jsonb
                    THEN NULL ELSE p_artifact->>'translated_title' END;
    v_body := CASE WHEN p_artifact->'translated_body' = 'null'::jsonb
                   THEN NULL ELSE p_artifact->>'translated_body' END;
    IF (v_title IS NULL) <> (v_body IS NULL)
       OR (v_title IS NOT NULL AND (btrim(v_title) = '' OR btrim(v_body) = '')) THEN
        RAISE EXCEPTION 'translation output must be a complete non-empty title/body pair'
            USING ERRCODE = '22023';
    END IF;

    IF v_title IS NULL THEN
        IF p_artifact->>'title_quality_status' <> 'unavailable'
           OR p_artifact->>'body_quality_status' <> 'unavailable'
           OR p_artifact->>'title_review_status' <> 'pending'
           OR p_artifact->>'body_review_status' <> 'pending' THEN
            RAISE EXCEPTION 'unavailable translation pair has invalid field statuses'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF p_artifact->>'title_quality_status' = 'unavailable'
           OR p_artifact->>'body_quality_status' = 'unavailable' THEN
            RAISE EXCEPTION 'complete translation pair cannot be marked unavailable'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    v_quality_status := CASE
        WHEN p_artifact->>'title_quality_status' = 'unavailable'
         AND p_artifact->>'body_quality_status' = 'unavailable' THEN 'unavailable'
        WHEN p_artifact->>'title_quality_status' = 'integrity_failed'
          OR p_artifact->>'body_quality_status' = 'integrity_failed' THEN 'integrity_failed'
        ELSE 'integrity_passed' END;
    v_review_status := CASE
        WHEN p_artifact->>'title_review_status' = 'human_reviewed'
         AND p_artifact->>'body_review_status' = 'human_reviewed' THEN 'human_reviewed'
        WHEN p_artifact->>'title_review_status' = 'needs_review'
          OR p_artifact->>'body_review_status' = 'needs_review' THEN 'needs_review'
        ELSE 'pending' END;

    v_revision := (p_artifact->>'revision')::INTEGER;
    IF v_revision IS NULL THEN
        RAISE EXCEPTION 'translation revision is required' USING ERRCODE = '22023';
    END IF;
    v_supersedes := NULLIF(p_artifact->>'supersedes_translation_id', '')::UUID;
    IF v_revision < 1
       OR (v_revision = 1 AND v_supersedes IS NOT NULL)
       OR (v_revision > 1 AND v_supersedes IS NULL) THEN
        RAISE EXCEPTION 'invalid translation revision lineage' USING ERRCODE = '23514';
    END IF;

    IF v_supersedes IS NOT NULL THEN
        PERFORM 1
          FROM public.rni_news_translations AS prior
         WHERE prior.translation_id = v_supersedes
           AND prior.source_id = p_artifact->>'source_id'
           AND prior.provider_id = v_permit.provider_id
           AND prior.provider_item_id = v_permit.provider_item_id
           AND prior.source_revision = v_permit.source_revision
           AND prior.source_title_hash = v_permit.source_title_hash
           AND prior.source_body_hash = v_permit.source_body_hash
           AND prior.target_language = v_permit.target_language
           AND prior.revision = v_revision - 1
         FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'translation correction does not supersede the prior exact source revision'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF v_permit.state = 'finalized' THEN
        SELECT * INTO v_existing
          FROM public.rni_news_translations
         WHERE translation_id = v_permit.translation_id;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.idempotency_key <> p_operation_id
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'finalized permit replay conflicts with stored artifact'
                USING ERRCODE = '23505';
        END IF;
        RETURN v_existing.translation_id;
    END IF;

    IF v_permit.state <> 'consumed' THEN
        RAISE EXCEPTION 'translation permit must be consumed before finalization'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.operation_kind IS NULL THEN
        RAISE EXCEPTION 'legacy permit without operation kind cannot be finalized'
            USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_operation
      FROM public.rni_translation_provider_operations
     WHERE permit_id = p_permit_id
     FOR UPDATE;
    IF NOT FOUND OR v_operation.operation_kind IS DISTINCT FROM v_permit.operation_kind THEN
        RAISE EXCEPTION 'operation ledger kind does not match immutable permit kind'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind = 'provider_translation'
       AND v_operation.state <> 'dispatching' THEN
        RAISE EXCEPTION 'provider translation must claim dispatch before finalization'
            USING ERRCODE = '42501';
    ELSIF v_permit.operation_kind = 'human_correction'
       AND (v_operation.state <> 'claimed'
            OR NULLIF(p_artifact->>'reviewer_id','') IS NULL
            OR COALESCE((p_artifact->>'revision')::INTEGER, 0) < 2
            OR NULLIF(p_artifact->>'supersedes_translation_id','') IS NULL
            OR p_artifact->>'engine_id' <> 'human-review') THEN
        RAISE EXCEPTION 'human correction requires reviewer identity and exact predecessor lineage'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_news_translations (
        translation_id, idempotency_key, source_id, provider_id, provider_item_id,
        source_revision, source_text_hash, source_language, target_language,
        translated_text, engine_id, engine_version, glossary_version, translated_at,
        quality_status, review_status, revision, supersedes_translation_id,
        reviewer_id, rights_attestation, source_contract_version,
        source_title_hash, source_body_hash, translated_title, translated_body,
        title_quality_status, body_quality_status, title_review_status, body_review_status
    ) VALUES (
        (p_artifact->>'translation_id')::UUID, p_operation_id,
        p_artifact->>'source_id', v_permit.provider_id, v_permit.provider_item_id,
        v_permit.source_revision, NULL, p_artifact->>'source_language',
        v_permit.target_language, NULL, p_artifact->>'engine_id',
        p_artifact->>'engine_version', p_artifact->>'glossary_version',
        (p_artifact->>'translated_at')::TIMESTAMPTZ,
        v_quality_status, v_review_status, v_revision, v_supersedes,
        NULLIF(p_artifact->>'reviewer_id',''), v_permit.attestation_envelope,
        v_permit.source_contract_version, v_permit.source_title_hash,
        v_permit.source_body_hash, v_title, v_body,
        p_artifact->>'title_quality_status', p_artifact->>'body_quality_status',
        p_artifact->>'title_review_status', p_artifact->>'body_review_status'
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING translation_id INTO v_translation_id;

    IF v_translation_id IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_news_translations
         WHERE idempotency_key = p_operation_id FOR UPDATE;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.quality_status <> v_quality_status
           OR v_existing.review_status <> v_review_status
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'translation idempotency key reused with conflicting artifact'
                USING ERRCODE = '23505';
        END IF;
        v_translation_id := v_existing.translation_id;
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'finalized', finalized_at = clock_timestamp(),
           translation_id = v_translation_id
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_finalized',
        p_actor_id, 'translation_permit_finalized', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'translation_id', v_translation_id,
                           'operation_id', p_operation_id)
    );
    RETURN v_translation_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_track_translation_provider_operation_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF OLD.state = 'issued' AND NEW.state = 'consumed' THEN
        INSERT INTO public.rni_translation_provider_operations (
            operation_id, permit_id, provider_id, provider_item_id, source_revision,
            source_title_hash, source_body_hash, target_language, operation_kind, state
        ) VALUES (
            NEW.operation_id, NEW.permit_id, NEW.provider_id, NEW.provider_item_id,
            NEW.source_revision, NEW.source_title_hash, NEW.source_body_hash,
            NEW.target_language, NEW.operation_kind, 'claimed'
        );
    ELSIF OLD.state = 'consumed' AND NEW.state = 'finalized' THEN
        UPDATE public.rni_translation_provider_operations
           SET state = 'finalized',
               finalized_translation_id = NEW.translation_id,
               updated_at = clock_timestamp()
         WHERE permit_id = NEW.permit_id
           AND operation_id = NEW.operation_id
           AND operation_kind = NEW.operation_kind
           AND ((NEW.operation_kind = 'provider_translation' AND state = 'dispatching')
             OR (NEW.operation_kind = 'human_correction' AND state = 'claimed'));
        IF NOT FOUND THEN
            RAISE EXCEPTION 'provider operation ledger entry missing during finalization'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_mark_translation_provider_dispatch_v1(
    p_operation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit_id UUID;
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;

    SELECT o.permit_id INTO v_permit_id
      FROM public.rni_translation_provider_operations AS o
     WHERE o.operation_id = p_operation_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Keep the global lock order: current decision, then permit, then operation.
    SELECT c.state AS current_state, d.expires_at,
           d.decision_version AS current_version,
           p.decision_version AS permit_version
      INTO v_current
      FROM public.rni_translation_permits AS p
      JOIN public.rni_rights_decision_current AS c
        ON c.decision_id = p.decision_id
      JOIN public.rni_rights_decisions AS d
        ON d.decision_id = c.decision_id
     WHERE p.permit_id = v_permit_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'current rights decision is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_current.current_state <> 'approved'
       OR v_current.current_version IS DISTINCT FROM v_current.permit_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision revoked, superseded or expired before provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = v_permit_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit disappeared before provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind IS DISTINCT FROM 'provider_translation'
       OR v_permit.state <> 'consumed'
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'consumed translation permit is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_provider_operations
       SET state = 'dispatching', updated_at = clock_timestamp()
     WHERE operation_id = p_operation_id
       AND permit_id = v_permit_id
       AND state = 'claimed';
    RETURN FOUND;
END;
$fn$;

DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT);

CREATE OR REPLACE FUNCTION public.rni_get_translation_provider_operation_v1(
    p_operation_id TEXT
)
RETURNS TABLE (
    operation_id TEXT,
    permit_id UUID,
    provider_id TEXT,
    provider_item_id TEXT,
    source_revision TEXT,
    source_title_hash TEXT,
    source_body_hash TEXT,
    target_language TEXT,
    operation_kind TEXT,
    state TEXT,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    finalized_translation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT o.operation_id, o.permit_id, o.provider_id, o.provider_item_id,
               o.source_revision, o.source_title_hash, o.source_body_hash,
               o.target_language, o.operation_kind, o.state, o.created_at, o.updated_at,
               o.finalized_translation_id
          FROM public.rni_translation_provider_operations AS o
         WHERE o.operation_id = p_operation_id;
END;
$fn$;


DROP FUNCTION IF EXISTS public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT);
DROP FUNCTION IF EXISTS public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT);

REVOKE ALL ON FUNCTION public.rni_append_rights_decision_v1(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) FROM PUBLIC;
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_operation_kind NOT IN ('provider_translation','human_correction')
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.provider_id <> p_provider_id
       OR v_permit.provider_item_id <> p_provider_item_id
       OR v_permit.source_revision <> p_source_revision
       OR v_permit.source_title_hash <> p_source_title_hash
       OR v_permit.source_body_hash <> p_source_body_hash
       OR v_permit.target_language <> p_target_language
       OR v_permit.operation_kind <> p_operation_kind
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'permit does not match exact translation operation' USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired' USING ERRCODE = '42501';
    END IF;
    -- TRUE means this call performed the one-time transition. A replay must
    -- never be interpreted by the caller as fresh permission to invoke a provider.
    IF v_permit.state IN ('consumed','finalized') THEN
        RETURN FALSE;
    END IF;
    IF v_permit.state <> 'issued' THEN
        RAISE EXCEPTION 'translation permit is not consumable' USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'consumed', consumed_at = clock_timestamp()
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_consumed',
        p_actor_id, 'translation_permit_consumed', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id)
    );
    RETURN TRUE;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_finalize_translation_permit(
    p_permit_id UUID,
    p_operation_id TEXT,
    p_artifact JSONB,
    p_attestation_sha256 TEXT,
    p_attestation_envelope JSONB,
    p_actor_id TEXT,
    p_correlation_id TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
    v_translation_id UUID;
    v_existing public.rni_news_translations%ROWTYPE;
    v_quality_status TEXT;
    v_review_status TEXT;
    v_title TEXT;
    v_body TEXT;
    v_revision INTEGER;
    v_supersedes UUID;
    v_operation public.rni_translation_provider_operations%ROWTYPE;
BEGIN
    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    -- Lock order is always current decision first, then permit. Revocation uses
    -- the same current-row lock, so finalize and revoke have a clear serial order.
    SELECT c.state AS current_state, d.expires_at, d.decision_version
      INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired before finalization'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id
     FOR UPDATE;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_artifact IS NULL OR jsonb_typeof(p_artifact) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'finalization evidence does not match issued permit'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired before finalization' USING ERRCODE = '42501';
    END IF;

    IF ARRAY(SELECT jsonb_object_keys(p_artifact) ORDER BY 1) IS DISTINCT FROM ARRAY[
        'body_quality_status','body_review_status','engine_id','engine_version',
        'glossary_version','idempotency_key','provider_id','provider_item_id',
        'reviewer_id','revision','source_body_hash','source_contract_version',
        'source_id','source_language','source_revision','source_title_hash',
        'supersedes_translation_id','target_language','title_quality_status',
        'title_review_status','translated_at','translated_body','translated_title',
        'translation_id'
    ]::TEXT[] THEN
        RAISE EXCEPTION 'translation artifact fields are incomplete or unexpected'
            USING ERRCODE = '22023';
    END IF;

    IF p_artifact->>'idempotency_key' IS DISTINCT FROM p_operation_id
       OR p_artifact->>'provider_id' IS DISTINCT FROM v_permit.provider_id
       OR p_artifact->>'provider_item_id' IS DISTINCT FROM v_permit.provider_item_id
       OR p_artifact->>'source_revision' IS DISTINCT FROM v_permit.source_revision
       OR p_artifact->>'source_contract_version' IS DISTINCT FROM v_permit.source_contract_version
       OR p_artifact->>'source_title_hash' IS DISTINCT FROM v_permit.source_title_hash
       OR p_artifact->>'source_body_hash' IS DISTINCT FROM v_permit.source_body_hash
       OR p_artifact->>'target_language' IS DISTINCT FROM v_permit.target_language
       OR p_artifact->>'source_id' IS DISTINCT FROM
            (v_permit.provider_id || ':' || v_permit.provider_item_id)
       OR jsonb_typeof(p_artifact->'translated_title') NOT IN ('string','null')
       OR jsonb_typeof(p_artifact->'translated_body') NOT IN ('string','null')
       OR p_artifact->>'source_language' IS NULL
       OR btrim(p_artifact->>'source_language') = ''
       OR p_artifact->>'engine_id' IS NULL OR btrim(p_artifact->>'engine_id') = ''
       OR p_artifact->>'engine_version' IS NULL OR btrim(p_artifact->>'engine_version') = ''
       OR p_artifact->>'glossary_version' IS NULL OR btrim(p_artifact->>'glossary_version') = ''
       OR p_artifact->>'translated_at' IS NULL
       OR p_artifact->>'translated_at' !~ '(Z|[+-][0-9]{2}:[0-9]{2})$'
       OR p_artifact->>'translation_id' IS NULL
       OR p_artifact->>'revision' IS NULL THEN
        RAISE EXCEPTION 'invalid translation finalization artifact identity'
            USING ERRCODE = '22023';
    END IF;

    v_title := CASE WHEN p_artifact->'translated_title' = 'null'::jsonb
                    THEN NULL ELSE p_artifact->>'translated_title' END;
    v_body := CASE WHEN p_artifact->'translated_body' = 'null'::jsonb
                   THEN NULL ELSE p_artifact->>'translated_body' END;
    IF (v_title IS NULL) <> (v_body IS NULL)
       OR (v_title IS NOT NULL AND (btrim(v_title) = '' OR btrim(v_body) = '')) THEN
        RAISE EXCEPTION 'translation output must be a complete non-empty title/body pair'
            USING ERRCODE = '22023';
    END IF;

    IF v_title IS NULL THEN
        IF p_artifact->>'title_quality_status' <> 'unavailable'
           OR p_artifact->>'body_quality_status' <> 'unavailable'
           OR p_artifact->>'title_review_status' <> 'pending'
           OR p_artifact->>'body_review_status' <> 'pending' THEN
            RAISE EXCEPTION 'unavailable translation pair has invalid field statuses'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF p_artifact->>'title_quality_status' = 'unavailable'
           OR p_artifact->>'body_quality_status' = 'unavailable' THEN
            RAISE EXCEPTION 'complete translation pair cannot be marked unavailable'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    v_quality_status := CASE
        WHEN p_artifact->>'title_quality_status' = 'unavailable'
         AND p_artifact->>'body_quality_status' = 'unavailable' THEN 'unavailable'
        WHEN p_artifact->>'title_quality_status' = 'integrity_failed'
          OR p_artifact->>'body_quality_status' = 'integrity_failed' THEN 'integrity_failed'
        ELSE 'integrity_passed' END;
    v_review_status := CASE
        WHEN p_artifact->>'title_review_status' = 'human_reviewed'
         AND p_artifact->>'body_review_status' = 'human_reviewed' THEN 'human_reviewed'
        WHEN p_artifact->>'title_review_status' = 'needs_review'
          OR p_artifact->>'body_review_status' = 'needs_review' THEN 'needs_review'
        ELSE 'pending' END;

    v_revision := (p_artifact->>'revision')::INTEGER;
    IF v_revision IS NULL THEN
        RAISE EXCEPTION 'translation revision is required' USING ERRCODE = '22023';
    END IF;
    v_supersedes := NULLIF(p_artifact->>'supersedes_translation_id', '')::UUID;
    IF v_revision < 1
       OR (v_revision = 1 AND v_supersedes IS NOT NULL)
       OR (v_revision > 1 AND v_supersedes IS NULL) THEN
        RAISE EXCEPTION 'invalid translation revision lineage' USING ERRCODE = '23514';
    END IF;

    IF v_supersedes IS NOT NULL THEN
        PERFORM 1
          FROM public.rni_news_translations AS prior
         WHERE prior.translation_id = v_supersedes
           AND prior.source_id = p_artifact->>'source_id'
           AND prior.provider_id = v_permit.provider_id
           AND prior.provider_item_id = v_permit.provider_item_id
           AND prior.source_revision = v_permit.source_revision
           AND prior.source_title_hash = v_permit.source_title_hash
           AND prior.source_body_hash = v_permit.source_body_hash
           AND prior.target_language = v_permit.target_language
           AND prior.revision = v_revision - 1
         FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'translation correction does not supersede the prior exact source revision'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF v_permit.state = 'finalized' THEN
        SELECT * INTO v_existing
          FROM public.rni_news_translations
         WHERE translation_id = v_permit.translation_id;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.idempotency_key <> p_operation_id
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'finalized permit replay conflicts with stored artifact'
                USING ERRCODE = '23505';
        END IF;
        RETURN v_existing.translation_id;
    END IF;

    IF v_permit.state <> 'consumed' THEN
        RAISE EXCEPTION 'translation permit must be consumed before finalization'
            USING ERRCODE = '42501';
    END IF;

    IF v_permit.operation_kind IS NULL THEN
        RAISE EXCEPTION 'legacy permit without operation kind cannot be finalized'
            USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_operation
      FROM public.rni_translation_provider_operations
     WHERE permit_id = p_permit_id
     FOR UPDATE;
    IF NOT FOUND OR v_operation.operation_kind IS DISTINCT FROM v_permit.operation_kind THEN
        RAISE EXCEPTION 'operation ledger kind does not match immutable permit kind'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind = 'provider_translation'
       AND v_operation.state <> 'dispatching' THEN
        RAISE EXCEPTION 'provider translation must claim dispatch before finalization'
            USING ERRCODE = '42501';
    ELSIF v_permit.operation_kind = 'human_correction'
       AND (v_operation.state <> 'claimed'
            OR NULLIF(p_artifact->>'reviewer_id','') IS NULL
            OR COALESCE((p_artifact->>'revision')::INTEGER, 0) < 2
            OR NULLIF(p_artifact->>'supersedes_translation_id','') IS NULL
            OR p_artifact->>'engine_id' <> 'human-review') THEN
        RAISE EXCEPTION 'human correction requires reviewer identity and exact predecessor lineage'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_news_translations (
        translation_id, idempotency_key, source_id, provider_id, provider_item_id,
        source_revision, source_text_hash, source_language, target_language,
        translated_text, engine_id, engine_version, glossary_version, translated_at,
        quality_status, review_status, revision, supersedes_translation_id,
        reviewer_id, rights_attestation, source_contract_version,
        source_title_hash, source_body_hash, translated_title, translated_body,
        title_quality_status, body_quality_status, title_review_status, body_review_status
    ) VALUES (
        (p_artifact->>'translation_id')::UUID, p_operation_id,
        p_artifact->>'source_id', v_permit.provider_id, v_permit.provider_item_id,
        v_permit.source_revision, NULL, p_artifact->>'source_language',
        v_permit.target_language, NULL, p_artifact->>'engine_id',
        p_artifact->>'engine_version', p_artifact->>'glossary_version',
        (p_artifact->>'translated_at')::TIMESTAMPTZ,
        v_quality_status, v_review_status, v_revision, v_supersedes,
        NULLIF(p_artifact->>'reviewer_id',''), v_permit.attestation_envelope,
        v_permit.source_contract_version, v_permit.source_title_hash,
        v_permit.source_body_hash, v_title, v_body,
        p_artifact->>'title_quality_status', p_artifact->>'body_quality_status',
        p_artifact->>'title_review_status', p_artifact->>'body_review_status'
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING translation_id INTO v_translation_id;

    IF v_translation_id IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_news_translations
         WHERE idempotency_key = p_operation_id FOR UPDATE;
        IF NOT FOUND
           OR v_existing.translation_id IS DISTINCT FROM (p_artifact->>'translation_id')::UUID
           OR v_existing.source_id <> p_artifact->>'source_id'
           OR v_existing.provider_id <> v_permit.provider_id
           OR v_existing.provider_item_id <> v_permit.provider_item_id
           OR v_existing.source_revision <> v_permit.source_revision
           OR v_existing.source_contract_version <> v_permit.source_contract_version
           OR v_existing.source_title_hash <> v_permit.source_title_hash
           OR v_existing.source_body_hash <> v_permit.source_body_hash
           OR v_existing.source_language <> p_artifact->>'source_language'
           OR v_existing.target_language <> v_permit.target_language
           OR v_existing.translated_title IS DISTINCT FROM v_title
           OR v_existing.translated_body IS DISTINCT FROM v_body
           OR v_existing.engine_id <> p_artifact->>'engine_id'
           OR v_existing.engine_version <> p_artifact->>'engine_version'
           OR v_existing.glossary_version <> p_artifact->>'glossary_version'
           OR v_existing.translated_at <> (p_artifact->>'translated_at')::TIMESTAMPTZ
           OR v_existing.quality_status <> v_quality_status
           OR v_existing.review_status <> v_review_status
           OR v_existing.title_quality_status <> p_artifact->>'title_quality_status'
           OR v_existing.body_quality_status <> p_artifact->>'body_quality_status'
           OR v_existing.title_review_status <> p_artifact->>'title_review_status'
           OR v_existing.body_review_status <> p_artifact->>'body_review_status'
           OR v_existing.revision <> v_revision
           OR v_existing.supersedes_translation_id IS DISTINCT FROM v_supersedes
           OR v_existing.reviewer_id IS DISTINCT FROM NULLIF(p_artifact->>'reviewer_id','')
           OR v_existing.rights_attestation <> v_permit.attestation_envelope THEN
            RAISE EXCEPTION 'translation idempotency key reused with conflicting artifact'
                USING ERRCODE = '23505';
        END IF;
        v_translation_id := v_existing.translation_id;
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'finalized', finalized_at = clock_timestamp(),
           translation_id = v_translation_id
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_finalized',
        p_actor_id, 'translation_permit_finalized', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'translation_id', v_translation_id,
                           'operation_id', p_operation_id)
    );
    RETURN v_translation_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_track_translation_provider_operation_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF OLD.state = 'issued' AND NEW.state = 'consumed' THEN
        INSERT INTO public.rni_translation_provider_operations (
            operation_id, permit_id, provider_id, provider_item_id, source_revision,
            source_title_hash, source_body_hash, target_language, operation_kind, state
        ) VALUES (
            NEW.operation_id, NEW.permit_id, NEW.provider_id, NEW.provider_item_id,
            NEW.source_revision, NEW.source_title_hash, NEW.source_body_hash,
            NEW.target_language, NEW.operation_kind, 'claimed'
        );
    ELSIF OLD.state = 'consumed' AND NEW.state = 'finalized' THEN
        UPDATE public.rni_translation_provider_operations
           SET state = 'finalized',
               finalized_translation_id = NEW.translation_id,
               updated_at = clock_timestamp()
         WHERE permit_id = NEW.permit_id
           AND operation_id = NEW.operation_id
           AND operation_kind = NEW.operation_kind
           AND ((NEW.operation_kind = 'provider_translation' AND state = 'dispatching')
             OR (NEW.operation_kind = 'human_correction' AND state = 'claimed'));
        IF NOT FOUND THEN
            RAISE EXCEPTION 'provider operation ledger entry missing during finalization'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_mark_translation_provider_dispatch_v1(
    p_operation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit_id UUID;
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;

    SELECT o.permit_id INTO v_permit_id
      FROM public.rni_translation_provider_operations AS o
     WHERE o.operation_id = p_operation_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Keep the global lock order: current decision, then permit, then operation.
    SELECT c.state AS current_state, d.expires_at,
           d.decision_version AS current_version,
           p.decision_version AS permit_version
      INTO v_current
      FROM public.rni_translation_permits AS p
      JOIN public.rni_rights_decision_current AS c
        ON c.decision_id = p.decision_id
      JOIN public.rni_rights_decisions AS d
        ON d.decision_id = c.decision_id
     WHERE p.permit_id = v_permit_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'current rights decision is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_current.current_state <> 'approved'
       OR v_current.current_version IS DISTINCT FROM v_current.permit_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision revoked, superseded or expired before provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = v_permit_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit disappeared before provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.operation_kind IS DISTINCT FROM 'provider_translation'
       OR v_permit.state <> 'consumed'
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'consumed translation permit is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_provider_operations
       SET state = 'dispatching', updated_at = clock_timestamp()
     WHERE operation_id = p_operation_id
       AND permit_id = v_permit_id
       AND state = 'claimed';
    RETURN FOUND;
END;
$fn$;

DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT);

CREATE OR REPLACE FUNCTION public.rni_get_translation_provider_operation_v1(
    p_operation_id TEXT
)
RETURNS TABLE (
    operation_id TEXT,
    permit_id UUID,
    provider_id TEXT,
    provider_item_id TEXT,
    source_revision TEXT,
    source_title_hash TEXT,
    source_body_hash TEXT,
    target_language TEXT,
    operation_kind TEXT,
    state TEXT,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    finalized_translation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT o.operation_id, o.permit_id, o.provider_id, o.provider_item_id,
               o.source_revision, o.source_title_hash, o.source_body_hash,
               o.target_language, o.operation_kind, o.state, o.created_at, o.updated_at,
               o.finalized_translation_id
          FROM public.rni_translation_provider_operations AS o
         WHERE o.operation_id = p_operation_id;
END;
$fn$;


DROP FUNCTION IF EXISTS public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT);
DROP FUNCTION IF EXISTS public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT);

REVOKE ALL ON FUNCTION public.rni_append_rights_decision_v1(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,JSONB,TEXT,TEXT,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) FROM PUBLIC;
