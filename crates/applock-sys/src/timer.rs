//! Event-driven Windows waitable timers and synchronization events (zero polling).

use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CancelWaitableTimer, CreateEventW, CreateWaitableTimerW, SetEvent, SetWaitableTimer,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};

use crate::WinError;

const WAIT_SECOND: u32 = WAIT_OBJECT_0 + 1;

/// Outcome returned by `wait_event_or_timer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Wakeup `SyncEvent` was signaled.
    EventSignaled,
    /// Armed `WaitableTimer` fired.
    TimerFired,
    /// `WaitForMultipleObjects` returned an error (`GetLastError`).
    Failed(u32),
}

/// Thread-safe auto-reset Win32 event handle.
pub struct SyncEvent {
    handle: HANDLE,
}

// SAFETY: `SetEvent` and `WaitForSingleObject` on a Win32 event handle are thread-safe across
// threads; `CloseHandle` runs once in `Drop` when no references remain.
unsafe impl Send for SyncEvent {}
// SAFETY: Signaling (`SetEvent`) and waiting on the inner handle are thread-safe OS operations.
unsafe impl Sync for SyncEvent {}

impl SyncEvent {
    /// Creates an auto-reset, initially non-signaled Win32 event.
    ///
    /// # Errors
    /// Returns `WinError` if `CreateEventW` fails.
    pub fn new() -> Result<Self, WinError> {
        // SAFETY: Null attributes and null name create a private auto-reset event.
        let handle = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if handle.is_null() {
            // SAFETY: Reads thread-local last error immediately after `CreateEventW` failure.
            let code = unsafe { GetLastError() };
            return Err(WinError {
                code,
                context: "CreateEventW",
            });
        }
        Ok(Self { handle })
    }

    /// Signals the event, waking any thread waiting on it.
    pub fn signal(&self) {
        // SAFETY: `self.handle` stays valid for the lifetime of `SyncEvent`.
        unsafe {
            let _ = SetEvent(self.handle);
        }
    }

    /// Blocks efficiently (`INFINITE`) until `signal()` is called.
    pub fn wait_forever(&self) -> bool {
        // SAFETY: `self.handle` stays valid for the lifetime of `SyncEvent`.
        let res = unsafe { WaitForSingleObject(self.handle, INFINITE) };
        res == WAIT_OBJECT_0
    }
}

impl Drop for SyncEvent {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is uniquely owned by `SyncEvent` and closed once.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Single-thread Win32 waitable timer (`CreateWaitableTimerW`).
pub struct WaitableTimer {
    handle: HANDLE,
}

impl WaitableTimer {
    /// Creates a synchronization (auto-reset) waitable timer.
    ///
    /// # Errors
    /// Returns `WinError` if `CreateWaitableTimerW` fails.
    pub fn new() -> Result<Self, WinError> {
        // SAFETY: Null attributes and null name create a private auto-reset waitable timer.
        let handle = unsafe { CreateWaitableTimerW(ptr::null(), 0, ptr::null()) };
        if handle.is_null() {
            // SAFETY: Reads thread-local last error immediately after `CreateWaitableTimerW` failure.
            let code = unsafe { GetLastError() };
            return Err(WinError {
                code,
                context: "CreateWaitableTimerW",
            });
        }
        Ok(Self { handle })
    }

    /// Arms a one-shot timer to fire after `delay` (clamped to at least 1 ms).
    ///
    /// # Errors
    /// Returns `WinError` if `SetWaitableTimer` fails.
    pub fn set_once(&self, delay: Duration) -> Result<(), WinError> {
        let ticks_100ns = u128::from(delay.as_millis()).max(1).saturating_mul(10_000);
        let positive = i64::try_from(ticks_100ns).unwrap_or(i64::MAX / 2);
        let due_time: i64 = -positive;
        // SAFETY: `due_time` points to a valid stack `i64`; no APC routine is passed.
        let ok = unsafe {
            SetWaitableTimer(self.handle, &raw const due_time, 0, None, ptr::null(), 0)
        };
        if ok == 0 {
            // SAFETY: Reads thread-local last error immediately after `SetWaitableTimer` failure.
            let code = unsafe { GetLastError() };
            return Err(WinError {
                code,
                context: "SetWaitableTimer",
            });
        }
        Ok(())
    }

    /// Disarms any pending due time on this timer.
    pub fn cancel(&self) {
        // SAFETY: `self.handle` stays valid for the lifetime of `WaitableTimer`.
        unsafe {
            let _ = CancelWaitableTimer(self.handle);
        }
    }
}

impl Drop for WaitableTimer {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is uniquely owned by `WaitableTimer` and closed once.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Blocks with `INFINITE` timeout until either `event` is signaled or `timer` fires.
#[must_use]
pub fn wait_event_or_timer(event: &SyncEvent, timer: &WaitableTimer) -> WaitOutcome {
    let handles = [event.handle, timer.handle];
    // SAFETY: Both handles in `handles` remain valid for the duration of `WaitForMultipleObjects`.
    let res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    if res == WAIT_OBJECT_0 {
        WaitOutcome::EventSignaled
    } else if res == WAIT_SECOND {
        WaitOutcome::TimerFired
    } else {
        // SAFETY: Reads last error when `WaitForMultipleObjects` fails.
        let code = unsafe { GetLastError() };
        WaitOutcome::Failed(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_event_and_waitable_timer_wake_cleanly() -> Result<(), WinError> {
        let ev = SyncEvent::new()?;
        let timer = WaitableTimer::new()?;

        ev.signal();
        assert_eq!(wait_event_or_timer(&ev, &timer), WaitOutcome::EventSignaled);

        timer.set_once(Duration::from_millis(25))?;
        assert_eq!(wait_event_or_timer(&ev, &timer), WaitOutcome::TimerFired);
        Ok(())
    }
}
