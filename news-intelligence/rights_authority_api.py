"""Authenticated internal HTTP boundary for RNI rights decisions and permits."""
from fastapi import FastAPI


def create_app(
    decision_store,
    attestation_issuer,
    permit_service,
    *,
    authenticate=None,
    authorize_approver=None,
    authorize_permit_issuer=None,
):
    if not all(callable(value) for value in (
        authenticate, authorize_approver, authorize_permit_issuer
    )):
        raise ValueError("Rights Authority API requires explicit authentication and authorization")
    return FastAPI(title="RNI Internal Rights Authority API", version="1.0.0")
