"""Authenticated write-boundary tests for the isolated RNI Rights Authority API."""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_authority_api import create_app


def decision_payload():
    return {
        "decision_id": "decision-v1",
        "decision_series_id": "series-1",
        "provider_id": "provider-a",
        "provider_item_id": "item-1",
        "source_revision": "revision-1",
        "source_contract_version": "rni-canonical-source-v1",
        "source_title_hash": "a" * 64,
        "source_body_hash": "b" * 64,
        "rights_classification": {
            "collection": "permitted",
            "storage": "permitted",
            "internal_research": "permitted",
            "translation": "permitted",
            "display": "unknown",
            "redistribution": "prohibited",
        },
        "scope": {
            "action": "translate",
            "target_language": "fa",
            "operation_kind": "provider_translation",
        },
        "authorization_document_ref": "urn:license:fixture",
        "issued_at": "2026-12-29T10:00:00Z",
        "expires_at": "2027-01-01T10:00:00Z",
        "correlation_id": "corr-1",
        # These must never override authenticated identity claims.
        "approver_id": "attacker-controlled-approver",
        "recorded_by": "attacker-controlled-service",
    }


def permit_payload():
    return {
        "decision_id": "decision-v1",
        "operation_id": "c" * 64,
        "request": {
            "source_id": "source-1",
            "provider_id": "provider-a",
            "provider_item_id": "item-1",
            "source_revision": "revision-1",
            "source_title_hash": "a" * 64,
            "source_body_hash": "b" * 64,
            "source_language": "en",
            "target_language": "fa",
        },
        "operation_kind": "provider_translation",
        "correlation_id": "corr-permit-1",
        "envelope": {"payloadType": "attacker", "payload": "untrusted", "signatures": []},
    }


class DecisionStore:
    def __init__(self):
        self.appended = []
        self.revocations = []

    async def append_decision_version(self, record):
        self.appended.append(record)
        return 1

    async def revoke_decision(self, decision_id, version, actor_id, reason_code, correlation_id):
        self.revocations.append((decision_id, version, actor_id, reason_code, correlation_id))
        return True


class AttestationIssuer:
    def __init__(self):
        self.issued = []
        self.envelope = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": "authority-generated-payload",
            "signatures": [{"keyid": "test-key", "sig": "authority-generated-signature"}],
        }

    async def issue_translation_attestation_v2(self, decision_id, request, *, operation_kind):
        self.issued.append((decision_id, request, operation_kind))
        return self.envelope


class PermitService:
    def __init__(self):
        self.issued = []

    async def issue(self, *args, **kwargs):
        self.issued.append((args, kwargs))
        return SimpleNamespace(
            permit_id="permit-1",
            operation_id=kwargs.get("operation_id", args[1] if len(args) > 1 else "c" * 64),
            decision_id=args[0],
            decision_version=1,
            expires_at=datetime(2026, 12, 29, 10, 5, tzinfo=timezone.utc),
            operation_kind=kwargs["operation_kind"],
        )


class RejectionAuditSink:
    def __init__(self):
        self.events = []

    async def append_rejection(self, event):
        self.events.append(dict(event))


class RightsAuthorityApiTests(unittest.TestCase):
    def setUp(self):
        self.store = DecisionStore()
        self.issuer = AttestationIssuer()
        self.permits = PermitService()
        self.audit_sink = RejectionAuditSink()
        self.principal = {
            "subject_id": "person:alice",
            "service_id": "service:rni-authority",
            "permissions": [
                "rni:rights:approve",
                "rni:rights:revoke",
                "rni:permit:issue",
            ],
        }
        self.authz_calls = []

        def authenticate(request):
            return self.principal

        def authorize_approver(principal, action, resource):
            self.authz_calls.append(
                ("approver", principal["subject_id"], action, dict(resource))
            )
            if principal["subject_id"] != "person:alice":
                return False
            if action == "approve":
                return resource.get("provider_id") == "provider-a"
            if action == "revoke":
                return resource.get("decision_id") == "decision-v1"
            return False

        def authorize_permit_issuer(principal, action=None, resource=None):
            self.authz_calls.append(
                ("permit", principal["service_id"], action, dict(resource or {}))
            )
            if principal["service_id"] != "service:rni-authority":
                return False
            if resource is None:
                return True
            return (
                action == "issue_permit"
                and resource.get("provider_id") == "provider-a"
                and resource.get("target_language") == "fa"
                and resource.get("operation_kind") == "provider_translation"
            )

        self.app = create_app(
            self.store,
            self.issuer,
            self.permits,
            authenticate=authenticate,
            authorize_approver=authorize_approver,
            authorize_permit_issuer=authorize_permit_issuer,
            audit_sink=self.audit_sink,
        )
        self.client = TestClient(self.app)

    def test_api_refuses_to_start_without_all_trusted_authorization_dependencies(self):
        with self.assertRaises(ValueError):
            create_app(self.store, self.issuer, self.permits)
        with self.assertRaises(ValueError):
            create_app(
                self.store, self.issuer, self.permits,
                authenticate=lambda request: self.principal,
                authorize_approver=lambda *args: True,
            )

    def test_routes_are_internal_post_only_and_do_not_expose_read_endpoints(self):
        routes = [
            route for route in self.app.routes
            if getattr(route, "path", "").startswith("/internal/v1/")
        ]
        self.assertEqual(
            {route.path for route in routes},
            {
                "/internal/v1/rights-decisions",
                "/internal/v1/rights-decisions/{decision_id}/revocation",
                "/internal/v1/translation-permits",
            },
        )
        self.assertTrue(all(route.methods == {"POST"} for route in routes))

    def test_unauthenticated_decision_write_is_rejected(self):
        app = create_app(
            self.store,
            self.issuer,
            self.permits,
            authenticate=lambda request: None,
            authorize_approver=lambda *args: True,
            authorize_permit_issuer=lambda principal: True,
            audit_sink=self.audit_sink,
        )
        response = TestClient(app).post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.store.appended, [])

    def test_missing_approval_permission_is_rejected_before_authorizer_or_store(self):
        self.principal["permissions"] = ["rni:permit:issue"]
        response = self.client.post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.authz_calls, [])
        self.assertEqual(self.store.appended, [])

    def test_approver_must_be_authorized_for_the_exact_source_scope(self):
        payload = decision_payload()
        payload["provider_id"] = "provider-outside-approval-scope"
        response = self.client.post("/internal/v1/rights-decisions", json=payload)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.store.appended, [])
        self.assertEqual(self.authz_calls[-1][2], "approve")
        self.assertEqual(
            self.authz_calls[-1][3]["provider_id"],
            "provider-outside-approval-scope",
        )

    def test_unapproved_principal_cannot_create_rights_decision(self):
        self.principal["subject_id"] = "person:unapproved"
        response = self.client.post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.store.appended, [])

    def test_decision_actor_and_recorder_come_only_from_trusted_principal(self):
        response = self.client.post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 201)
        record = self.store.appended[0]
        self.assertEqual(record.approver_id, "person:alice")
        self.assertEqual(record.recorded_by, "service:rni-authority")
        self.assertNotEqual(record.approver_id, "attacker-controlled-approver")
        self.assertNotEqual(record.recorded_by, "attacker-controlled-service")
        self.assertEqual(response.json()["decision_version"], 1)
        self.assertEqual(self.authz_calls[-1][2], "approve")
        self.assertEqual(self.authz_calls[-1][3]["provider_id"], "provider-a")
        self.assertEqual(self.authz_calls[-1][3]["source_revision"], "revision-1")

    def test_revocation_actor_is_derived_from_authenticated_principal(self):
        response = self.client.post(
            "/internal/v1/rights-decisions/decision-v1/revocation",
            json={
                "version": 1,
                "reason_code": "license_withdrawn",
                "correlation_id": "corr-revoke-1",
                "actor_id": "attacker-controlled-actor",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.store.revocations,
            [("decision-v1", 1, "person:alice", "license_withdrawn", "corr-revoke-1")],
        )
        self.assertEqual(self.authz_calls[-1][2], "revoke")
        self.assertEqual(self.authz_calls[-1][3], {"decision_id": "decision-v1", "version": 1})

    def test_permit_issue_actor_is_derived_from_authenticated_service_identity(self):
        response = self.client.post(
            "/internal/v1/translation-permits", json=permit_payload()
        )
        self.assertEqual(response.status_code, 201)
        args, kwargs = self.permits.issued[0]
        self.assertEqual(self.issuer.issued[0][0], "decision-v1")
        self.assertEqual(self.issuer.issued[0][2], "provider_translation")
        self.assertEqual(args[0], "decision-v1")
        self.assertEqual(args[3], self.issuer.envelope)
        self.assertEqual(kwargs["actor_id"], "service:rni-authority")
        self.assertEqual(kwargs["operation_kind"], "provider_translation")
        self.assertEqual(response.json()["permit_id"], "permit-1")

    def test_permit_issuer_must_be_authorized_for_the_exact_source_scope(self):
        payload = permit_payload()
        payload["request"]["provider_id"] = "provider-outside-permit-scope"
        response = self.client.post("/internal/v1/translation-permits", json=payload)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.issuer.issued, [])
        self.assertEqual(self.permits.issued, [])
        self.assertEqual(self.authz_calls[-1][2], "issue_permit")
        self.assertEqual(
            self.authz_calls[-1][3],
            {
                "decision_id": "decision-v1",
                "operation_id": "c" * 64,
                "provider_id": "provider-outside-permit-scope",
                "provider_item_id": "item-1",
                "source_revision": "revision-1",
                "source_title_hash": "a" * 64,
                "source_body_hash": "b" * 64,
                "source_language": "en",
                "target_language": "fa",
                "operation_kind": "provider_translation",
            },
        )

    def test_missing_permit_permission_is_rejected_before_permit_authorizer(self):
        self.principal["permissions"] = ["rni:rights:approve"]
        response = self.client.post(
            "/internal/v1/translation-permits", json=permit_payload()
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.authz_calls, [])
        self.assertEqual(self.permits.issued, [])

    def test_oversized_request_body_is_rejected_before_persistence(self):
        response = self.client.post(
            "/internal/v1/rights-decisions",
            content=b'{"padding":"' + b"x" * (70 * 1024) + b'"}',
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.store.appended, [])

    def test_audit_logs_are_metadata_only_and_exclude_request_body(self):
        import logging

        payload = decision_payload()
        payload["untrusted_private_marker"] = "do-not-log-this-secret"
        with self.assertLogs("rights_authority_api", level=logging.INFO) as captured:
            response = self.client.post("/internal/v1/rights-decisions", json=payload)
        self.assertEqual(response.status_code, 201)
        rendered = "\n".join(captured.output)
        self.assertIn("decision_append", rendered)
        self.assertIn("person:alice", rendered)
        self.assertNotIn("do-not-log-this-secret", rendered)
        self.assertNotIn("attacker-controlled-approver", rendered)

    def test_missing_correlation_id_is_a_client_error_not_an_internal_error(self):
        payload = decision_payload()
        payload.pop("correlation_id")
        response = self.client.post("/internal/v1/rights-decisions", json=payload)
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.store.appended, [])

    def test_invalid_decision_payload_is_rejected_without_store_write(self):
        payload = decision_payload()
        payload["source_title_hash"] = "not-a-hash"
        response = self.client.post("/internal/v1/rights-decisions", json=payload)
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.store.appended, [])


    def test_api_refuses_to_start_without_durable_rejection_audit_sink(self):
        with self.assertRaises(ValueError):
            create_app(
                self.store,
                self.issuer,
                self.permits,
                authenticate=lambda request: self.principal,
                authorize_approver=lambda *args: True,
                authorize_permit_issuer=lambda principal, action, resource: True,
            )


    def test_rejected_oversized_request_is_durably_audited_without_request_data(self):
        secret_marker = "never-persist-this-request-body"
        response = self.client.post(
            "/internal/v1/rights-decisions?token=query-secret",
            content=b'{"padding":"' + secret_marker.encode() + b'"' + b"x" * (70 * 1024) + b'"}',
            headers={
                "content-type": "application/json",
                "x-correlation-id": "safe-correlation-1",
            },
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(len(self.audit_sink.events), 1)
        event = self.audit_sink.events[0]
        self.assertEqual(
            set(event),
            {
                "event_id", "route_template", "http_method", "http_status",
                "reason_code", "actor_id", "correlation_id",
            },
        )
        self.assertEqual(event["route_template"], "/internal/v1/rights-decisions")
        self.assertEqual(event["http_method"], "POST")
        self.assertEqual(event["http_status"], 413)
        self.assertEqual(event["reason_code"], "payload_too_large")
        self.assertEqual(event["actor_id"], "person:alice")
        self.assertRegex(
            event["correlation_id"],
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )
        self.assertNotEqual(event["correlation_id"], "safe-correlation-1")
        self.assertNotIn(secret_marker, repr(event))
        self.assertNotIn("query-secret", repr(event))
        self.assertEqual(len(event["event_id"]), 36)

    def test_unauthenticated_rejection_is_audited_without_claiming_an_actor(self):
        app = create_app(
            self.store,
            self.issuer,
            self.permits,
            authenticate=lambda request: None,
            authorize_approver=lambda *args: True,
            authorize_permit_issuer=lambda *args: True,
            audit_sink=self.audit_sink,
        )
        response = TestClient(app).post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(len(self.audit_sink.events), 1)
        self.assertIsNone(self.audit_sink.events[0]["actor_id"])
        self.assertEqual(self.audit_sink.events[0]["http_status"], 401)
        self.assertEqual(
            self.audit_sink.events[0]["route_template"],
            "/internal/v1/rights-decisions",
        )

    def test_audit_sink_failure_replaces_rejection_response_with_service_unavailable(self):
        class BrokenAuditSink:
            async def append_rejection(self, event):
                raise RuntimeError("sensitive connection details must not escape")

        app = create_app(
            self.store,
            self.issuer,
            self.permits,
            authenticate=lambda request: self.principal,
            authorize_approver=lambda *args: True,
            authorize_permit_issuer=lambda *args: True,
            audit_sink=BrokenAuditSink(),
        )
        response = TestClient(app).post(
            "/internal/v1/rights-decisions",
            content=b'{"padding":"' + b"x" * (70 * 1024) + b'"}',
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": "request could not be safely recorded"})
        self.assertNotIn("sensitive connection details", response.text)

    def test_successful_rights_decision_does_not_create_rejection_audit_event(self):
        response = self.client.post(
            "/internal/v1/rights-decisions", json=decision_payload()
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(self.audit_sink.events, [])


    def test_unmatched_and_unhandled_server_errors_are_durably_audited(self):
        async def crash_route():
            raise RuntimeError("private-internal-failure-detail")

        self.app.add_api_route(
            "/internal/v1/test-crash", crash_route, methods=["GET"]
        )
        missing = self.client.get(
            "/internal/v1/not-a-route?credential=query-secret"
        )
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(self.audit_sink.events[-1]["route_template"], "unmatched")
        self.assertEqual(self.audit_sink.events[-1]["reason_code"], "not_found")

        failed = self.client.get("/internal/v1/test-crash")
        self.assertEqual(failed.status_code, 500)
        self.assertEqual(
            failed.json(), {"detail": "internal server error"}
        )
        event = self.audit_sink.events[-1]
        self.assertEqual(event["route_template"], "unmatched")
        self.assertEqual(event["http_status"], 500)
        self.assertEqual(event["reason_code"], "internal_error")
        self.assertNotIn("private-internal-failure-detail", repr(event))
        self.assertNotIn("private-internal-failure-detail", failed.text)
        self.assertNotIn("query-secret", repr(event))


    def test_untrusted_correlation_values_are_not_persisted_in_security_audit(self):
        payload = decision_payload()
        payload["correlation_id"] = "ghp_bodySecretToken"
        payload["source_title_hash"] = "invalid-hash"
        with self.assertLogs("rights_authority_api", level="INFO") as captured:
            response = self.client.post(
                "/internal/v1/rights-decisions",
                json=payload,
                headers={"x-correlation-id": "ghp_headerSecretToken"},
            )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(len(self.audit_sink.events), 1)
        event = self.audit_sink.events[0]
        self.assertNotIn("ghp_bodySecretToken", repr(event))
        self.assertNotIn("ghp_headerSecretToken", repr(event))
        self.assertNotIn("ghp_bodySecretToken", "\n".join(captured.output))
        self.assertNotIn("ghp_headerSecretToken", "\n".join(captured.output))
        self.assertRegex(
            event["correlation_id"],
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )


if __name__ == "__main__":
    unittest.main()
