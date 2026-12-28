"""Source-contract tests for the host-wide MT5 collector singleton lock."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "mt5" / "Rava_Execution_Lock.mqh"
EA_PATH = ROOT / "mt5" / "Rava_XAUUSD_Demo_Execution_Collector.mq5"


class MT5ExecutionLockSourceTests(unittest.TestCase):
    def lock_source(self):
        self.assertTrue(LOCK.is_file(), "exclusive collector lock helper is missing")
        return LOCK.read_text(encoding="utf-8")

    def ea_source(self):
        return EA_PATH.read_text(encoding="utf-8")

    def test_lock_uses_common_file_without_share_flags(self):
        source = self.lock_source()
        self.assertIn("FILE_COMMON", source)
        self.assertIn("FILE_READ", source)
        self.assertIn("FILE_WRITE", source)
        self.assertIn("FILE_BIN", source)
        self.assertNotIn("FILE_SHARE_READ", source)
        self.assertNotIn("FILE_SHARE_WRITE", source)

    def test_lock_acquire_and_release_have_explicit_handle_ownership(self):
        source = self.lock_source()
        self.assertIn("bool RavaExecutionLockAcquire(", source)
        self.assertIn("bool RavaExecutionLockRelease(", source)
        self.assertIn("FileOpen(", source)
        self.assertIn("FileClose(", source)
        self.assertIn("INVALID_HANDLE", source)

    def test_lock_file_is_not_deleted_or_replaced(self):
        source = self.lock_source()
        self.assertNotIn("FileDelete(", source)
        self.assertNotIn("FileMove(", source)
        # FILE_WRITE alone recreates/truncates an existing file. The paired
        # FILE_READ | FILE_WRITE mode preserves it and creates only if absent.
        self.assertRegex(
            source,
            r"FileOpen\([\s\S]*?FILE_READ\s*\|\s*FILE_WRITE\s*\|\s*FILE_BIN\s*\|\s*FILE_COMMON",
        )

    def test_enabled_on_init_acquires_lock_before_recovery_and_timer(self):
        source = self.ea_source()
        on_init = source[source.index("int OnInit()"):source.index("void OnDeinit(")]
        self.assertIn("RavaExecutionLockAcquire(", on_init)
        acquire = on_init.index("RavaExecutionLockAcquire(")
        recovery = on_init.index("RavaRunNativeStartupRecovery(")
        timer = on_init.index("EventSetTimer(")
        self.assertLess(acquire, recovery)
        self.assertLess(acquire, timer)

    def test_all_post_acquisition_init_failure_paths_release_lock(self):
        source = self.ea_source()
        on_init = source[source.index("int OnInit()"):source.index("void OnDeinit(")]
        acquire = on_init.index("RavaExecutionLockAcquire(")
        after = on_init[acquire:]
        for failure in (
            "RavaRunNativeStartupRecovery(",
            "AddSnapshot(",
            "LoadPersistentCount(",
        ):
            self.assertIn(failure, after)
        self.assertRegex(after, r"RavaExecutionLockRelease\(")

    def test_deinit_releases_lock(self):
        source = self.ea_source()
        deinit = source[source.index("void OnDeinit("):source.index("void OnTimer(")]
        self.assertIn("RavaExecutionLockRelease(", deinit)

    def test_disabled_mode_skips_lock_recovery_and_timer(self):
        source = self.ea_source()
        on_init = source[source.index("int OnInit()"):source.index("void OnDeinit(")]
        disabled = on_init.index("if(!EnableDemoExperiments)")
        early_return = on_init.index("return INIT_SUCCEEDED;", disabled)
        self.assertLess(early_return, on_init.index("RavaExecutionLockAcquire("))
        self.assertLess(early_return, on_init.index("RavaRunNativeStartupRecovery("))
        self.assertLess(early_return, on_init.index("EventSetTimer("))


    def test_timer_fails_closed_if_lock_handle_is_invalid(self):
        source = self.ea_source()
        timer = source[source.index("void OnTimer()"):source.index("// Reconcile an exit callback")]
        self.assertIn("g_rava_execution_lock_handle == INVALID_HANDLE", timer)
        self.assertIn("g_halted = true", timer)

    def test_trade_transaction_callback_fails_closed_if_lock_handle_is_invalid(self):
        source = self.ea_source()
        callback = source[source.index("void OnTradeTransaction("):]
        self.assertIn("g_rava_execution_lock_handle == INVALID_HANDLE", callback)
        self.assertIn("g_halted = true", callback)


if __name__ == "__main__":
    unittest.main()
