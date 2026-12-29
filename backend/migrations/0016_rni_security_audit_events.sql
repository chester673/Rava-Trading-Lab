-- Durable metadata-only ledger for rejected Rights Authority HTTP requests.
-- Request bodies, query strings, raw paths, credentials, signatures and source text
-- are intentionally absent from this schema.

CREATE TABLE IF NOT EXISTS public.rni_security_audit_events (
    event_id UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    route_template TEXT NOT NULL
        CHECK (route_template IN (
            '/internal/v1/rights-decisions',
            '/internal/v1/rights-decisions/{decision_id}/revocation',
            '/internal/v1/translation-permits',
            'unmatched'
        )),
    http_method TEXT NOT NULL
        CHECK (http_method ~ '^[A-Z]{1,10}$'),
    http_status INTEGER NOT NULL
        CHECK (http_status BETWEEN 400 AND 599),
    reason_code TEXT NOT NULL
        CHECK (reason_code IN (
            'bad_request', 'unauthorized', 'forbidden', 'not_found',
            'method_not_allowed', 'conflict', 'payload_too_large',
            'unsupported_media_type', 'invalid_request', 'rate_limited',
            'service_unavailable', 'internal_error', 'client_error', 'server_error'
        )),
    actor_id TEXT
        CHECK (actor_id IS NULL OR actor_id ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    correlation_id TEXT NOT NULL
        CHECK (correlation_id ~ '^[A-Za-z0-9_.:-]{1,128}$')
);

CREATE INDEX IF NOT EXISTS rni_security_audit_events_occurred_at_idx
    ON public.rni_security_audit_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS rni_security_audit_events_correlation_idx
    ON public.rni_security_audit_events (correlation_id);

COMMENT ON TABLE public.rni_security_audit_events IS
    'Append-only metadata-only record of rejected RNI Rights Authority HTTP requests; never stores request content.';
COMMENT ON COLUMN public.rni_security_audit_events.route_template IS
    'Allowlisted route template only; never a raw path, path parameter or query string.';
COMMENT ON COLUMN public.rni_security_audit_events.actor_id IS
    'Optional identifier from a validated host principal; NULL for unauthenticated requests.';

CREATE OR REPLACE FUNCTION public.rni_reject_security_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    RAISE EXCEPTION 'RNI security audit history is append-only'
        USING ERRCODE = '55000';
END;
$fn$;

DROP TRIGGER IF EXISTS rni_security_audit_events_no_update_delete
    ON public.rni_security_audit_events;
CREATE TRIGGER rni_security_audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON public.rni_security_audit_events
    FOR EACH ROW EXECUTE FUNCTION public.rni_reject_security_audit_mutation();

DROP TRIGGER IF EXISTS rni_security_audit_events_no_truncate
    ON public.rni_security_audit_events;
CREATE TRIGGER rni_security_audit_events_no_truncate
    BEFORE TRUNCATE ON public.rni_security_audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.rni_reject_security_audit_mutation();

CREATE OR REPLACE FUNCTION public.rni_append_security_audit_rejection_v1(
    p_event_id UUID,
    p_route_template TEXT,
    p_http_method TEXT,
    p_http_status INTEGER,
    p_reason_code TEXT,
    p_actor_id TEXT,
    p_correlation_id TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF p_event_id IS NULL
       OR p_route_template IS NULL
       OR p_route_template NOT IN (
           '/internal/v1/rights-decisions',
           '/internal/v1/rights-decisions/{decision_id}/revocation',
           '/internal/v1/translation-permits',
           'unmatched'
       )
       OR p_http_method IS NULL OR p_http_method !~ '^[A-Z]{1,10}$'
       OR p_http_status IS NULL OR p_http_status < 400 OR p_http_status > 599
       OR p_reason_code IS NULL OR p_reason_code NOT IN (
           'bad_request', 'unauthorized', 'forbidden', 'not_found',
           'method_not_allowed', 'conflict', 'payload_too_large',
           'unsupported_media_type', 'invalid_request', 'rate_limited',
           'service_unavailable', 'internal_error', 'client_error', 'server_error'
       )
       OR (p_actor_id IS NOT NULL AND p_actor_id !~ '^[A-Za-z0-9_.:-]{1,128}$')
       OR p_correlation_id IS NULL
       OR p_correlation_id !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN
        RAISE EXCEPTION 'invalid RNI rejection audit metadata'
            USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.rni_security_audit_events (
        event_id, route_template, http_method, http_status,
        reason_code, actor_id, correlation_id
    ) VALUES (
        p_event_id, p_route_template, p_http_method, p_http_status,
        p_reason_code, p_actor_id, p_correlation_id
    );
END;
$fn$;

REVOKE ALL PRIVILEGES ON TABLE public.rni_security_audit_events FROM PUBLIC;
REVOKE ALL PRIVILEGES ON FUNCTION public.rni_append_security_audit_rejection_v1(
    UUID,TEXT,TEXT,INTEGER,TEXT,TEXT,TEXT
) FROM PUBLIC;
