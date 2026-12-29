"""HTTP boundary tests for mandatory authentication and per-source ACLs."""
import sys
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))
sys.path.insert(0, str(ROOT / "backend"))

from rni_http_api import create_app


class Repository:
    def __init__(self):
        self.record = {
            "provider_id": "licensed-fixture",
            "provider_item_id": "story-1",
            "revision_id": "rev-1",
            "headline": "Fixture",
            "body": "Fixture body",
            "rights_classification": {
                "collection": "permitted", "storage": "permitted",
                "internal_research": "unknown", "translation": "permitted", "display": "permitted",
                "redistribution": "permitted",
            },
        }

    async def get_revision(self, provider_id, provider_item_id, revision_id=None):
        if provider_id != "licensed-fixture" or provider_item_id != "story-1":
            return None
        if revision_id is not None and revision_id != "rev-1":
            return None
        return dict(self.record)

    async def list_translations(self, provider_id, provider_item_id, source_revision):
        return [{
            "translation_id": "translation-1",
            "provider_id": provider_id,
            "provider_item_id": provider_item_id,
            "source_revision": source_revision,
            "translated_text": "ترجمه",
            "engine_id": "fixture",
            "engine_version": "1",
            "glossary_version": "fa-1",
            "source_text_hash": "a" * 64,
            "source_language": "en",
            "target_language": "fa",
            "translated_at": "2026-12-28T10:00:00Z",
            "quality_status": "integrity_passed",
            "review_status": "pending",
            "revision": 1,
            "supersedes_translation_id": None,
        }]


class NewsHttpApiTests(unittest.TestCase):
    def test_api_refuses_to_start_without_authentication_and_source_acl(self):
        with self.assertRaises(ValueError):
            create_app(Repository())
        with self.assertRaises(ValueError):
            create_app(Repository(), authenticate=lambda request: {"permissions": ["rni:read"]})

    def test_unauthenticated_request_is_rejected(self):
        app = create_app(
            Repository(),
            authenticate=lambda request: None,
            authorize_source=lambda principal, provider, item: True,
        )
        response = TestClient(app).get("/v1/news/licensed-fixture/story-1")
        self.assertEqual(response.status_code, 401)

    def test_missing_read_permission_is_rejected_before_source_acl(self):
        calls = []
        app = create_app(
            Repository(),
            authenticate=lambda request: {"permissions": []},
            authorize_source=lambda *args: calls.append(args) or True,
        )
        response = TestClient(app).get("/v1/news/licensed-fixture/story-1")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(calls, [])

    def test_source_acl_denial_does_not_disclose_item_existence(self):
        app = create_app(
            Repository(),
            authenticate=lambda request: {"permissions": ["rni:read"]},
            authorize_source=lambda principal, provider, item: False,
        )
        response = TestClient(app).get("/v1/news/licensed-fixture/story-1")
        self.assertEqual(response.status_code, 404)

    def test_authorized_read_and_translation_are_get_only(self):
        app = create_app(
            Repository(),
            authenticate=lambda request: {"permissions": ["rni:read"]},
            authorize_source=lambda principal, provider, item: (
                provider == "licensed-fixture" and item == "story-1"
            ),
        )
        client = TestClient(app)
        article = client.get("/v1/news/licensed-fixture/story-1?revision_id=rev-1")
        self.assertEqual(article.status_code, 200)
        self.assertEqual(article.json()["revision_id"], "rev-1")
        translation = client.get(
            "/v1/news/licensed-fixture/story-1/translations?source_revision=rev-1"
        )
        self.assertEqual(translation.status_code, 200)
        self.assertEqual(translation.json()[0]["translated_text"], "ترجمه")
        rni_routes = [route for route in app.routes if getattr(route, "path", "").startswith("/v1/")]
        self.assertTrue(rni_routes)
        self.assertTrue(all(route.methods == {"GET"} for route in rni_routes))


    def test_v2_lineage_endpoint_is_read_only_and_marks_legacy_head_suppressed(self):
        app = create_app(
            Repository(),
            authenticate=lambda request: {"permissions": ["rni:read"]},
            authorize_source=lambda principal, provider, item: True,
        )
        client = TestClient(app)
        response = client.get(
            "/v2/news/licensed-fixture/story-1/translation-lineages?source_revision=rev-1"
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["schema_version"], "rni-translation-lineages-v1")
        self.assertEqual(len(payload["lineages"]), 1)
        self.assertEqual(payload["lineages"][0]["head_state"], "suppressed")
        self.assertEqual(
            payload["lineages"][0]["suppression_reason"],
            "unsupported_source_contract",
        )
        self.assertIsNone(payload["lineages"][0]["candidate"])
        routes = [
            route for route in app.routes
            if getattr(route, "path", "").startswith("/v2/")
        ]
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].methods, {"GET"})


if __name__ == "__main__":
    unittest.main()
