"""Authenticated, read-only HTTP surface for Rava News Intelligence.

Authentication and source/tenant authorization are mandatory injected
integrations. This module deliberately ships no local token or password scheme.
"""
from __future__ import annotations

import inspect
from typing import Any, Callable

from fastapi import Depends, FastAPI, HTTPException, Query, Request

from read_api import NewsReadAccessError, NewsReadService


def _permissions(principal: Any) -> set[str]:
    if isinstance(principal, dict):
        values = principal.get("permissions", ())
    else:
        values = getattr(principal, "permissions", ())
    if isinstance(values, str):
        values = (values,)
    if not isinstance(values, (list, tuple, set, frozenset)):
        return set()
    return {value for value in values if isinstance(value, str)}


async def _call(callback: Callable, *args):
    value = callback(*args)
    if inspect.isawaitable(value):
        return await value
    return value


def create_app(repository, *, authenticate=None, authorize_source=None) -> FastAPI:
    """Create the API only when both authentication and source ACLs are supplied.

    authenticate(request) must return an identity with the rni:read
    permission, or None for unauthenticated callers.
    authorize_source(principal, provider_id, provider_item_id) must enforce
    tenant/source scope and return True only when this identity may read it.
    """
    if not callable(authenticate) or not callable(authorize_source):
        raise ValueError("RNI API requires explicit authentication and source authorization")
    service = NewsReadService(repository)
    app = FastAPI(title="Rava News Intelligence API", version="1.0.0")

    async def require_reader(request: Request):
        principal = await _call(authenticate, request)
        if principal is None:
            raise HTTPException(status_code=401, detail="authentication required")
        if "rni:read" not in _permissions(principal):
            raise HTTPException(status_code=403, detail="RNI read permission required")
        return principal

    async def require_source_access(principal, provider_id: str, provider_item_id: str):
        allowed = await _call(authorize_source, principal, provider_id, provider_item_id)
        if allowed is not True:
            # Do not reveal whether an inaccessible source exists.
            raise HTTPException(status_code=404, detail="news item not found")

    @app.get("/v1/news/{provider_id}/{provider_item_id}")
    async def get_news(
        provider_id: str,
        provider_item_id: str,
        revision_id: str | None = Query(default=None, min_length=1),
        principal=Depends(require_reader),
    ):
        await require_source_access(principal, provider_id, provider_item_id)
        try:
            return await service.get_article(provider_id, provider_item_id, revision_id)
        except NewsReadAccessError as exc:
            raise HTTPException(status_code=404, detail="news item not found") from exc

    @app.get("/v1/news/{provider_id}/{provider_item_id}/translations")
    async def get_translations(
        provider_id: str,
        provider_item_id: str,
        source_revision: str = Query(min_length=1),
        principal=Depends(require_reader),
    ):
        await require_source_access(principal, provider_id, provider_item_id)
        try:
            return await service.get_translations(
                provider_id, provider_item_id, source_revision
            )
        except NewsReadAccessError as exc:
            raise HTTPException(status_code=404, detail="news item not found") from exc


    @app.get("/v2/news/{provider_id}/{provider_item_id}/translation-lineages")
    async def get_translation_lineages(
        provider_id: str,
        provider_item_id: str,
        source_revision: str = Query(min_length=1),
        principal=Depends(require_reader),
    ):
        await require_source_access(principal, provider_id, provider_item_id)
        try:
            return await service.get_translation_lineages(
                provider_id, provider_item_id, source_revision
            )
        except NewsReadAccessError as exc:
            raise HTTPException(status_code=404, detail="news item not found") from exc

    return app
