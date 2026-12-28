//+------------------------------------------------------------------+
//| Host-wide exclusive singleton lock for the Rava MT5 collector.  |
//| The file is a lock target only; no account or credential data is  |
//| written to it.                                                   |
//+------------------------------------------------------------------+
#ifndef RAVA_EXECUTION_LOCK_MQH
#define RAVA_EXECUTION_LOCK_MQH

int g_rava_execution_lock_handle = INVALID_HANDLE;

// FILE_COMMON places the lock target in the terminal common Files
// directory. Omitting both FILE_SHARE flags requests exclusive access.
// Keep the handle open for the entire active EA lifetime.
bool RavaExecutionLockAcquire()
{
   if(g_rava_execution_lock_handle != INVALID_HANDLE)
      return false;

   ResetLastError();
   int handle = FileOpen("Rava_XAUUSD_Execution_Collector.lock",
                         FILE_READ | FILE_WRITE | FILE_BIN | FILE_COMMON);
   if(handle == INVALID_HANDLE)
   {
      Print("Rava collector could not acquire exclusive host lock; error=",
            GetLastError());
      return false;
   }

   g_rava_execution_lock_handle = handle;
   return true;
}

// Closing the handle releases the OS-managed exclusive lock. The file is
// deliberately neither deleted nor replaced, so a process crash cannot
// leave a stale logical lock behind.
bool RavaExecutionLockRelease()
{
   if(g_rava_execution_lock_handle == INVALID_HANDLE)
      return true;

   FileClose(g_rava_execution_lock_handle);
   g_rava_execution_lock_handle = INVALID_HANDLE;
   return true;
}

#endif // RAVA_EXECUTION_LOCK_MQH
