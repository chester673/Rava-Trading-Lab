"""Authenticated internal HTTP boundary for RNI rights decisions and permits.

The host application supplies authentication and authorization integrations.
This module never trusts actor identifiers supplied in request bodies and
never accepts caller-supplied signing envelopes for permit issuance.
"""
from __future__ import annotations

import inspect
import json
import logging
import re
from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4
from typing import Any, Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from rights_decision_store import (
    RightsDecisionRecord,
    validate_rights_decision,
)
from translation_v1 import TranslationFieldsRequest


_LOG = logging.getLogger("rights_authority_api")
_MAX_REQUEST_BYTES = 64 * 1024
_SAFE_METADATA = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$", re.ASCII)


def _field(principal: Any, name: str):
    if isinstance(principal, Mapping):
        return principal.get(name)
    return getattr(principal, name, None)


def _permissions(principal: Any) -> set[str]:
    values = _field(principal, "permissions")
    if isinstance(values, str):
        values = (values,)
    if not isinstance(values, (list, tuple, set, frozenset)):
        return set()
    return {value for value in values if isinstance(value, str)}


def _identity(principal: Any, name: str) -> str:
    value = _field(principal, name)
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise HTTPException(status_code=403, detail="authenticated identity is incomplete")
    return value.strip()


def _safe_metadata(value: Any) -> str:
    if isinstance(value, str) and _SAFE_METADATA.fullmatch(value):
        return value
    return "-"


def _audit(action: str, outcome: str, *, actor_id=None, correlation_id=None) -> None:
    # Deliberately log metadata only. Never pass request bodies, source text,
    # DSSE envelopes, signatures, credentials or authorization documents here.
    _LOG.info(
        "action=%s outcome=%s actor_id=%s correlation_id=%s",
        _safe_metadata(action),
        _safe_metadata(outcome),
        _safe_metadata(actor_id),
        _safe_metadata(correlation_id),
    )


async def _call(callback: Callable, *args, **kwargs):
    value = callback(*args, **kwargs)
    if inspect.isawaitable(value):
        return await value
    return value


async def _json_body(request: Request) -> dict:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="application/json is required")

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="invalid content length") from exc
        if declared_length < 0:
            raise HTTPException(status_code=400, detail="invalid content length")
        if declared_length > _MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="request body is too large")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="request body is too large")
        body.extend(chunk)

    try:
        payload = json.loads(bytes(body))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="invalid JSON request body") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="request body must be a JSON object")
    return payload


def _required_string(payload: Mapping, name: str, *, max_length: int = 1024) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _timestamp(payload: Mapping, name: str) -> datetime:
    value = _required_string(payload, name, max_length=64)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc


def _rejection_reason(status_code: int) -> str:
    return {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "invalid_request",
        429: "rate_limited",
        503: "service_unavailable",
    }.get(status_code, "internal_error" if status_code >= 500 else "client_error")


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    allowed = {
        "/internal/v1/rights-decisions",
        "/internal/v1/rights-decisions/{decision_id}/revocation",
        "/internal/v1/translation-permits",
    }
    return path if path in allowed else "unmatched"


def _rejection_event(request: Request, status_code: int) -> dict:
    state = request.scope.setdefault("state", {})
    correlation_id = state.get("rni_audit_correlation_id")
    if not isinstance(correlation_id, str) or not _SAFE_METADATA.fullmatch(correlation_id):
        correlation_id = _safe_metadata(request.headers.get("x-correlation-id"))
    if correlation_id == "-":
        correlation_id = str(uuid4())

    actor_id = state.get("rni_audit_actor_id")
    if not isinstance(actor_id, str) or not _SAFE_METADATA.fullmatch(actor_id):
        actor_id = None

    method = request.method
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,10}", method, re.ASCII):
        method = "UNKNOWN"

    return {
        "event_id": str(uuid4()),
        "route_template": _route_template(request),
        "http_method": method,
        "http_status": int(status_code),
        "reason_code": _rejection_reason(int(status_code)),
        "actor_id": actor_id,
        "correlation_id": correlation_id,
    }


async def _remember_correlation(request: Request, correlation_id: str) -> None:
    safe = _safe_metadata(correlation_id)
    if safe != "-":
        request.state.rni_audit_correlation_id = safe


def _validation_response(exc: Exception, *, action: str, actor_id: str, correlation_id: str):
    _audit(action, "rejected", actor_id=actor_id, correlation_id=correlation_id)
    if isinstance(exc, PermissionError):
        return HTTPException(status_code=403, detail="rights authorization denied")
    if isinstance(exc, (TypeError, ValueError)):
        return HTTPException(status_code=422, detail="invalid rights authority request")
    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate == "23505":
        return HTTPException(status_code=409, detail="rights authority state conflict")
    if sqlstate == "42501":
        return HTTPException(status_code=403, detail="database capability denied")
    return HTTPException(status_code=503, detail="rights authority operation unavailable")


def create_app(
    decision_store,
    attestation_issuer,
    permit_service,
    *,
    authenticate=None,
    authorize_approver=None,
    authorize_permit_issuer=None,
    audit_sink=None,
) -> FastAPI:
    """Create the internal API only with trusted host authentication integrations.

    authenticate(request) returns a principal with stable subject_id,
    service_id and permissions claims. authorize_approver(principal, action,
    resource) validates the host's resource-scoped approval/revocation
    entitlement. authorize_permit_issuer(principal, action, resource)
    validates permit issuance for the exact decision, operation, source
    revision, hashes, languages and operation kind. These callbacks are
    intentionally injected; no identity provider is selected here.
    """
    if not callable(authenticate) or not callable(authorize_approver) or not callable(
        authorize_permit_issuer
    ):
        raise ValueError("Rights Authority API requires explicit authentication and authorization")
    if not callable(getattr(audit_sink, "append_rejection", None)):
        raise ValueError("Rights Authority API requires a durable rejection audit sink")
    if not callable(getattr(decision_store, "append_decision_version", None)) or not callable(
        getattr(decision_store, "revoke_decision", None)
    ):
        raise ValueError("Rights Authority API requires a decision store")
    if not callable(getattr(attestation_issuer, "issue_translation_attestation_v2", None)):
        raise ValueError("Rights Authority API requires a v2 attestation issuer")
    if not callable(getattr(permit_service, "issue", None)):
        raise ValueError("Rights Authority API requires a permit service")


    @app.middleware("http")
    async def durable_rejection_audit(request: Request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            try:
                await _call(audit_sink.append_rejection, _rejection_event(request, 500))
            except Exception:
                _LOG.error("durable rejection audit persistence failed")
                return JSONResponse(
                    status_code=503,
                    content={"detail": "request could not be safely recorded"},
                )
            return JSONResponse(
                status_code=500,
                content={"detail": "internal server error"},
            )

        if response.status_code >= 400:
            try:
                await _call(
                    audit_sink.append_rejection,
                    _rejection_event(request, response.status_code),
                )
            except Exception:
                _LOG.error("durable rejection audit persistence failed")
                return JSONResponse(
                    status_code=503,
                    content={"detail": "request could not be safely recorded"},
                )
        return response

    app = FastAPI(
        title="RNI Internal Rights Authority API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    async def require_principal(request: Request):
        try:
            principal = await _call(authenticate, request)
        except Exception as exc:
            _audit("authenticate", "unavailable")
            raise HTTPException(status_code=503, detail="authentication service unavailable") from exc
        if principal is None:
            _audit("authenticate", "denied")
            raise HTTPException(status_code=401, detail="authentication required")
        actor_id = _field(principal, "subject_id")
        if not isinstance(actor_id, str) or not _SAFE_METADATA.fullmatch(actor_id):
            actor_id = _field(principal, "service_id")
        request.state.rni_audit_actor_id = (
            actor_id if isinstance(actor_id, str) and _SAFE_METADATA.fullmatch(actor_id) else None
        )
        return principal

    async def require_permission(principal, permission: str, action: str):
        if permission not in _permissions(principal):
            _audit(action, "permission_denied", actor_id=_field(principal, "subject_id"))
            raise HTTPException(status_code=403, detail="required authority permission missing")

    async def require_authorization(callback, principal, action: str, *context):
        try:
            allowed = await _call(callback, principal, *context)
        except Exception as exc:
            _audit(action, "authorization_unavailable", actor_id=_field(principal, "subject_id"))
            raise HTTPException(status_code=503, detail="authorization service unavailable") from exc
        if allowed is not True:
            _audit(action, "authorization_denied", actor_id=_field(principal, "subject_id"))
            raise HTTPException(status_code=403, detail="authority authorization denied")

    @app.post("/internal/v1/rights-decisions", status_code=201)
    async def append_decision(request: Request, principal=Depends(require_principal)):
        await require_permission(principal, "rni:rights:approve", "decision_append")
        subject_id = _identity(principal, "subject_id")
        service_id = _identity(principal, "service_id")
        payload = await _json_body(request)
        correlation_id = None
        try:
            correlation_id = _required_string(payload, "correlation_id", max_length=128)
            await _remember_correlation(request, correlation_id)
            record = RightsDecisionRecord(
                decision_id=_required_string(payload, "decision_id"),
                decision_series_id=_required_string(payload, "decision_series_id"),
                provider_id=_required_string(payload, "provider_id"),
                provider_item_id=_required_string(payload, "provider_item_id"),
                source_revision=_required_string(payload, "source_revision"),
                source_contract_version=_required_string(payload, "source_contract_version", max_length=128),
                source_title_hash=_required_string(payload, "source_title_hash", max_length=64),
                source_body_hash=_required_string(payload, "source_body_hash", max_length=64),
                rights_classification=payload.get("rights_classification"),
                scope=payload.get("scope"),
                authorization_document_ref=_required_string(
                    payload, "authorization_document_ref"
                ),
                # These values are exclusively derived from validated host claims.
                approver_id=subject_id,
                issued_at=_timestamp(payload, "issued_at"),
                expires_at=_timestamp(payload, "expires_at"),
                recorded_by=service_id,
                correlation_id=correlation_id,
            )
            validate_rights_decision(record)
        except (PermissionError, TypeError, ValueError) as exc:
            raise _validation_response(
                exc, action="decision_append", actor_id=subject_id,
                correlation_id=correlation_id,
            ) from exc

        approval_resource = {
            "provider_id": record.provider_id,
            "provider_item_id": record.provider_item_id,
            "source_revision": record.source_revision,
            "decision_series_id": record.decision_series_id,
            "target_language": record.scope["target_language"],
            "operation_kind": record.scope["operation_kind"],
        }
        await require_authorization(
            authorize_approver, principal, "decision_append", "approve", approval_resource
        )
        try:
            version = await _call(decision_store.append_decision_version, record)
        except Exception as exc:
            raise _validation_response(
                exc, action="decision_append", actor_id=subject_id,
                correlation_id=correlation_id,
            ) from exc

        _audit("decision_append", "accepted", actor_id=subject_id, correlation_id=correlation_id)
        return JSONResponse(
            status_code=201,
            content={"decision_id": record.decision_id, "decision_version": int(version)},
        )

    @app.post("/internal/v1/rights-decisions/{decision_id}/revocation")
    async def revoke_decision(decision_id: str, request: Request, principal=Depends(require_principal)):
        await require_permission(principal, "rni:rights:revoke", "decision_revoke")
        subject_id = _identity(principal, "subject_id")
        payload = await _json_body(request)
        correlation_id = None
        try:
            correlation_id = _required_string(payload, "correlation_id", max_length=128)
            version = payload.get("version")
            if isinstance(version, bool) or not isinstance(version, int) or version < 1:
                raise ValueError("version must be a positive integer")
            reason_code = _required_string(payload, "reason_code", max_length=128)
            if not isinstance(decision_id, str) or not decision_id.strip():
                raise ValueError("decision_id must be non-empty")
        except (PermissionError, TypeError, ValueError) as exc:
            raise _validation_response(
                exc, action="decision_revoke", actor_id=subject_id,
                correlation_id=correlation_id,
            ) from exc

        await require_authorization(
            authorize_approver,
            principal,
            "decision_revoke",
            "revoke",
            {"decision_id": decision_id, "version": version},
        )
        try:
            revoked = await _call(
                decision_store.revoke_decision,
                decision_id, version, subject_id, reason_code, correlation_id,
            )
        except Exception as exc:
            raise _validation_response(
                exc, action="decision_revoke", actor_id=subject_id,
                correlation_id=correlation_id,
            ) from exc
        if revoked is not True:
            _audit("decision_revoke", "conflict", actor_id=subject_id, correlation_id=correlation_id)
            raise HTTPException(status_code=409, detail="decision is not currently revocable")
        _audit("decision_revoke", "accepted", actor_id=subject_id, correlation_id=correlation_id)
        return {"decision_id": decision_id, "decision_version": version, "state": "revoked"}

    @app.post("/internal/v1/translation-permits", status_code=201)
    async def issue_permit(request: Request, principal=Depends(require_principal)):
        await require_permission(principal, "rni:permit:issue", "permit_issue")
        service_id = _identity(principal, "service_id")
        payload = await _json_body(request)
        correlation_id = None
        try:
            correlation_id = _required_string(payload, "correlation_id", max_length=128)
            decision_id = _required_string(payload, "decision_id")
            operation_id = _required_string(payload, "operation_id", max_length=64)
            operation_kind = _required_string(payload, "operation_kind", max_length=64)
            request_fields = payload.get("request")
            if not isinstance(request_fields, Mapping):
                raise ValueError("request must be an object")
            translation_request = TranslationFieldsRequest(**request_fields)
            permit_resource = {
                "decision_id": decision_id,
                "operation_id": operation_id,
                "provider_id": translation_request.provider_id,
                "provider_item_id": translation_request.provider_item_id,
                "source_revision": translation_request.source_revision,
                "source_title_hash": translation_request.source_title_hash,
                "source_body_hash": translation_request.source_body_hash,
                "source_language": translation_request.source_language,
                "target_language": translation_request.target_language,
                "operation_kind": operation_kind,
            }
        except (PermissionError, TypeError, ValueError) as exc:
            raise _validation_response(
                exc, action="permit_issue", actor_id=service_id,
                correlation_id=correlation_id,
            ) from exc

        await require_authorization(
            authorize_permit_issuer,
            principal,
            "permit_issue",
            "issue_permit",
            permit_resource,
        )
        try:
            # Signing is performed inside the trusted authority boundary. The
            # caller cannot submit an envelope or choose the signing key.
            envelope = await _call(
                attestation_issuer.issue_translation_attestation_v2,
                decision_id,
                translation_request,
                operation_kind=operation_kind,
            )
            permit = await _call(
                permit_service.issue,
                decision_id,
                operation_id,
                translation_request,
                envelope,
                operation_kind=operation_kind,
                actor_id=service_id,
                correlation_id=correlation_id,
            )
        except (PermissionError, TypeError, ValueError) as exc:
            raise _validation_response(
                exc, action="permit_issue", actor_id=service_id,
                correlation_id=correlation_id,
            ) from exc
        except Exception as exc:
            raise _validation_response(
                exc, action="permit_issue", actor_id=service_id,
                correlation_id=correlation_id,
            ) from exc

        _audit("permit_issue", "accepted", actor_id=service_id, correlation_id=correlation_id)
        return JSONResponse(
            status_code=201,
            content={
                "permit_id": str(_field(permit, "permit_id")),
                "operation_id": str(_field(permit, "operation_id")),
                "decision_id": str(_field(permit, "decision_id")),
                "decision_version": int(_field(permit, "decision_version")),
                "expires_at": _field(permit, "expires_at").isoformat(),
                "operation_kind": str(_field(permit, "operation_kind")),
            },
        )

    return app
