"""Trusted rights-decision authority boundary for RNI translation attestations."""
from __future__ import annotations


class RightsAttestationIssuer:
    """Issue translation attestations from trusted decisions and canonical source data.

    Decision storage, source resolution and signing are injected trust boundaries.
    No private key or provider-specific source adapter is stored in this module.
    """

    def __init__(self, decision_store, source_resolver, signer):
        self._decision_store = decision_store
        self._source_resolver = source_resolver
        self._signer = signer

    async def issue_translation_attestation(self, decision_id, request, *, now=None):
        raise NotImplementedError("trusted rights attestation issuance is not implemented")
