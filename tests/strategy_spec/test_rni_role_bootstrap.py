"""Integration tests for fail-closed RNI PostgreSQL role bootstrap."""

import os
import unittest
from pathlib import Path

import asyncpg


ROOT = Path(__file__).resolve().parents[2]


class RniRoleBootstrapTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.database_url = os.environ.get("RNI_TEST_DATABASE_URL")
        if not cls.database_url:
            raise unittest.SkipTest("RNI_TEST_DATABASE_URL is not configured")

    async def asyncSetUp(self):
        self.admin = await asyncpg.connect(self.database_url)
        migrations = sorted((ROOT / "backend" / "migrations").glob("*.sql"))
        await self.admin.execute(
            "DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT)"
        )
        for migration_path in migrations:
            await self.admin.execute(migration_path.read_text(encoding="utf-8"))

        # Establish the expected, safe prerequisite roles and object ownership.
        await self.admin.execute(
            (ROOT / "backend" / "ops" / "rni_translation_roles.sql").read_text(
                encoding="utf-8"
            )
        )
        await self.admin.execute(
            "DROP OWNED BY rni_rights_source_reader"
        ) if await self.admin.fetchval(
            "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rni_rights_source_reader')"
        ) else None
        await self.admin.execute("DROP ROLE IF EXISTS rni_rights_source_reader")
        await self.admin.execute("CREATE ROLE rni_rights_source_reader LOGIN")

    async def asyncTearDown(self):
        await self.admin.execute("DROP OWNED BY rni_rights_source_reader")
        await self.admin.execute("DROP ROLE IF EXISTS rni_rights_source_reader")
        await self.admin.close()

    async def test_authority_bootstrap_rejects_preexisting_login_group_role(self):
        script = (ROOT / "backend" / "ops" / "rni_rights_authority_roles.sql").read_text(
            encoding="utf-8"
        )

        with self.assertRaises(asyncpg.PostgresError):
            await self.admin.execute(script)

        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolsuper, rolbypassrls "
            "FROM pg_roles WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertIsNotNone(role)
        self.assertTrue(role["rolcanlogin"])
        self.assertFalse(role["rolsuper"])
        self.assertFalse(role["rolbypassrls"])


if __name__ == "__main__":
    unittest.main()
