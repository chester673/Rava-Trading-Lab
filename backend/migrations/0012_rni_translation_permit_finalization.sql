-- Atomic, revocation-aware translation finalization.
-- The writer has EXECUTE permission only; the function inserts the artifact,
-- finalizes the one-time permit and appends the audit event in one transaction.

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

REVOKE ALL ON FUNCTION public.rni_finalize_translation_permit(UUID,TEXT,JSONB,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
