"""Integration tests for fail-closed RNI PostgreSQL role bootstrap."""

import os
import re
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

        await self.admin.execute(
            (ROOT / "backend" / "ops" / "rni_translation_roles.sql").read_text(
                encoding="utf-8"
            )
        )
        await self._drop_role_if_exists("rni_rights_source_reader")
        await self.admin.execute("CREATE ROLE rni_rights_source_reader LOGIN")

    async def asyncTearDown(self):
        for role_name in (
            "rni_test_login",
            "rni_test_nested_group",
            "rni_rights_source_reader",
        ):
            await self._drop_role_if_exists(role_name)
        await self.admin.close()

    async def _drop_role_if_exists(self, role_name):
        exists = await self.admin.fetchval(
            "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
            role_name,
        )
        if exists:
            await self.admin.execute(f"DROP OWNED BY {role_name}")
            await self.admin.execute(f"DROP ROLE {role_name}")

    async def _translation_script(self):
        return await self.admin.execute(
            (ROOT / "backend" / "ops" / "rni_translation_roles.sql").read_text(
                encoding="utf-8"
            )
        )

    async def _authority_script(self):
        return await self.admin.execute(
            (ROOT / "backend" / "ops" / "rni_rights_authority_roles.sql").read_text(
                encoding="utf-8"
            )
        )

    async def _assert_bootstrap_rejects(self):
        with self.assertRaises(asyncpg.PostgresError):
            await self._authority_script()

    async def test_authority_bootstrap_accepts_safe_preexisting_group_roles(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self._authority_script()
        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertFalse(role["rolcanlogin"])
        self.assertFalse(role["rolsuper"])
        self.assertFalse(role["rolbypassrls"])

    async def test_translation_bootstrap_rejects_unapproved_login_member(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self.admin.execute("CREATE ROLE rni_test_login LOGIN")
        await self.admin.execute(
            "GRANT rni_translation_writer TO rni_test_login"
        )
        with self.assertRaises(asyncpg.PostgresError):
            await self._translation_script()

    async def test_authority_bootstrap_rejects_unapproved_login_member(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self.admin.execute("CREATE ROLE rni_test_login LOGIN")
        await self.admin.execute(
            "GRANT rni_rights_source_reader TO rni_test_login"
        )
        await self._assert_bootstrap_rejects()

    async def test_authority_bootstrap_rejects_preexisting_login_group_role(self):
        await self._assert_bootstrap_rejects()
        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolsuper, rolbypassrls "
            "FROM pg_roles WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertIsNotNone(role)
        self.assertTrue(role["rolcanlogin"])
        self.assertFalse(role["rolsuper"])
        self.assertFalse(role["rolbypassrls"])

    async def test_authority_bootstrap_rejects_preexisting_superuser_group_role(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN SUPERUSER"
        )
        await self._assert_bootstrap_rejects()
        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolsuper FROM pg_roles "
            "WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertFalse(role["rolcanlogin"])
        self.assertTrue(role["rolsuper"])

    async def test_authority_bootstrap_rejects_preexisting_bypassrls_group_role(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN NOBYPASSRLS"
        )
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader BYPASSRLS"
        )
        await self._assert_bootstrap_rejects()
        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolbypassrls FROM pg_roles "
            "WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertFalse(role["rolcanlogin"])
        self.assertTrue(role["rolbypassrls"])

    async def test_authority_bootstrap_rejects_preexisting_administrative_attributes(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN "
            "CREATEROLE CREATEDB REPLICATION"
        )
        await self._assert_bootstrap_rejects()
        role = await self.admin.fetchrow(
            "SELECT rolcreaterole, rolcreatedb, rolreplication FROM pg_roles "
            "WHERE rolname = 'rni_rights_source_reader'"
        )
        self.assertTrue(role["rolcreaterole"])
        self.assertTrue(role["rolcreatedb"])
        self.assertTrue(role["rolreplication"])

    async def test_authority_bootstrap_rejects_nested_group_membership(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self.admin.execute("CREATE ROLE rni_test_nested_group NOLOGIN")
        await self.admin.execute(
            "GRANT rni_test_nested_group TO rni_rights_source_reader"
        )
        await self._assert_bootstrap_rejects()

    async def test_authority_bootstrap_rejects_elevated_login_member(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self.admin.execute(
            "CREATE ROLE rni_test_login LOGIN CREATEROLE"
        )
        await self.admin.execute(
            "GRANT rni_rights_source_reader TO rni_test_login"
        )
        await self._assert_bootstrap_rejects()
        role = await self.admin.fetchrow(
            "SELECT rolcanlogin, rolcreaterole FROM pg_roles "
            "WHERE rolname = 'rni_test_login'"
        )
        self.assertTrue(role["rolcanlogin"])
        self.assertTrue(role["rolcreaterole"])

    async def test_authority_bootstrap_rejects_membership_admin_option(self):
        await self.admin.execute(
            "ALTER ROLE rni_rights_source_reader NOLOGIN"
        )
        await self.admin.execute("CREATE ROLE rni_test_login LOGIN")
        await self.admin.execute(
            "GRANT rni_rights_source_reader TO rni_test_login WITH ADMIN OPTION"
        )
        await self._assert_bootstrap_rejects()


class RniSecurityDefinerSearchPathTests(unittest.TestCase):
    def test_security_definer_functions_exclude_writable_application_schemas(self):
        migration_paths = [
            ROOT / "backend" / "migrations" / f"{number:04d}_{suffix}.sql"
            for number, suffix in (
                (11, "rni_translation_permits"),
                (12, "rni_translation_permit_finalization"),
                (13, "rni_rights_authority_write_boundary"),
                (14, "rni_translation_provider_operation_ledger"),
                (15, "rni_translation_operation_kind"),
            )
        ]
        for migration_path in migration_paths:
            sql = migration_path.read_text(encoding="utf-8")
            definitions = re.findall(r"SECURITY\s+DEFINER\s+SET\s+search_path", sql, re.IGNORECASE)
            paths = re.findall(
                r"SET\s+search_path\s*=\s*([^\n]+)",
                sql,
                re.IGNORECASE,
            )
            self.assertEqual(
                len(definitions),
                len(paths),
                f"{migration_path.name} must pin search_path on every SECURITY DEFINER function",
            )
            for search_path in paths:
                normalized = search_path.split(" AS ")[0].strip().lower()
                self.assertNotIn(
                    "public",
                    normalized.split(","),
                    f"{migration_path.name} exposes a writable application schema in SECURITY DEFINER search_path",
                )
                self.assertEqual(
                    normalized,
                    "pg_catalog, pg_temp",
                    f"{migration_path.name} must use only trusted catalog and last-position temp schemas",
                )


if __name__ == "__main__":
    unittest.main()


