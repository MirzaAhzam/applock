//! Event-driven window watcher using `SetWinEventHook`.

use std::cell::RefCell;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, EnumChildWindows, GetAncestor, GetClassNameW, GetForegroundWindow,
    GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, IsWindow, IsWindowVisible,
    PostQuitMessage, TranslateMessage, EVENT_OBJECT_CLOAKED, EVENT_OBJECT_DESTROY,
    EVENT_OBJECT_HIDE, EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_SHOW, EVENT_OBJECT_UNCLOAKED,
    EVENT_SYSTEM_DESKTOPSWITCH, EVENT_SYSTEM_DIALOGSTART, EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZEEND, EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MOVESIZEEND, GA_ROOT,
    GWL_EXSTYLE, MSG, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_HOTKEY, WS_EX_TOOLWINDOW,
};

use crate::window::{get_window_bounds, is_window_cloaked, WindowBounds};
use crate::{process::query_image_path, WinError};

/// Window lifecycle events observed by `applock-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowEventKind {
    /// Foreground window changed.
    Foreground,
    /// Top-level window became visible (`EVENT_OBJECT_SHOW`).
    Shown,
    /// Window moved or resized.
    LocationChanged,
    /// Window was hidden.
    Hidden,
    /// Top-level window was destroyed (`EVENT_OBJECT_DESTROY`).
    Destroyed,
    /// Window started minimizing.
    Minimized,
    /// Desktop switched (Windows lock / UAC secure desktop).
    SessionLock,
    /// Global emergency exit shortcut (`Ctrl+Shift+Alt+Q`) pressed.
    EmergencyExit,
}

/// Event payload delivered from `SetWinEventHook` to `applock-agent`.
#[derive(Debug, Clone)]
pub struct WindowEvent {
    /// Event kind.
    pub kind: WindowEventKind,
    /// Raw target `HWND`.
    pub hwnd: isize,
    /// Resolved owning process ID.
    pub pid: u32,
    /// Full executable path of the owning process.
    pub image_path: String,
    /// Current physical screen bounds of `hwnd` (if available).
    pub bounds: Option<WindowBounds>,
}

type WindowEventHandler = Box<dyn FnMut(WindowEvent)>;
type OwnFocusHandler = Box<dyn FnMut(isize)>;

thread_local! {
    static HOOK_HANDLER: RefCell<Option<WindowEventHandler>> = const { RefCell::new(None) };
    static OWN_FOCUS_HANDLER: RefCell<Option<OwnFocusHandler>> = const { RefCell::new(None) };
}

/// RAII guard for a process-scoped `SetWinEventHook` that triggers a repaint callback
/// whenever the current process's window regains foreground focus or finishes restoring/moving.
pub struct OwnFocusRepaintHook {
    hooks: Vec<HWINEVENTHOOK>,
}

impl OwnFocusRepaintHook {
    /// Installs process-scoped `SetWinEventHook` hooks on the current UI thread.
    ///
    /// # Errors
    /// Returns `WinError` if installing any hook fails.
    pub fn install<F>(handler: F) -> Result<Self, WinError>
    where
        F: FnMut(isize) + 'static,
    {
        OWN_FOCUS_HANDLER.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(handler));
        });
        let pid = std::process::id();
        let events = [
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_MOVESIZEEND,
            EVENT_SYSTEM_MINIMIZEEND,
        ];
        let mut hooks = Vec::with_capacity(events.len());
        // SAFETY: `WINEVENT_OUTOFCONTEXT` delivers events to this thread's message loop for `pid`;
        // `Drop` unhooks every installed hook and clears `OWN_FOCUS_HANDLER`.
        unsafe {
            for ev in events {
                let hook = SetWinEventHook(
                    ev,
                    ev,
                    std::ptr::null_mut(),
                    Some(own_focus_win_event_proc),
                    pid,
                    0,
                    WINEVENT_OUTOFCONTEXT,
                );
                if hook.is_null() {
                    for h in hooks {
                        let _ = UnhookWinEvent(h);
                    }
                    OWN_FOCUS_HANDLER.with(|slot| *slot.borrow_mut() = None);
                    return Err(WinError {
                        code: 1,
                        context: "SetWinEventHook(OwnFocus)",
                    });
                }
                hooks.push(hook);
            }
        }
        Ok(Self { hooks })
    }
}

impl Drop for OwnFocusRepaintHook {
    fn drop(&mut self) {
        // SAFETY: Each hook handle was returned by `SetWinEventHook` on this thread.
        unsafe {
            for h in self.hooks.drain(..) {
                let _ = UnhookWinEvent(h);
            }
        }
        OWN_FOCUS_HANDLER.with(|slot| *slot.borrow_mut() = None);
    }
}

unsafe extern "system" fn own_focus_win_event_proc(
    _hook: HWINEVENTHOOK,
    _event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _event_time: u32,
) {
    if hwnd.is_null() {
        return;
    }
    let raw_hwnd = hwnd as isize;
    OWN_FOCUS_HANDLER.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            if let Some(cb) = guard.as_mut() {
                cb(raw_hwnd);
            }
        }
    });
}

/// Runs an event-driven `SetWinEventHook` loop on the current thread for foreground changes.
///
/// # Errors
/// Returns `WinError` if `SetWinEventHook` fails.
pub fn run_foreground_watcher<F>(mut handler: F) -> Result<(), WinError>
where
    F: FnMut(u32, &str) + 'static,
{
    run_window_watcher(move |ev| {
        if ev.kind == WindowEventKind::Foreground {
            handler(ev.pid, &ev.image_path);
        }
    })
}

/// Runs an event-driven `SetWinEventHook` loop listening for foreground, location-change,
/// hide, and minimize events.
///
/// # Errors
/// Returns `WinError` if `SetWinEventHook` fails.
pub fn run_window_watcher<F>(handler: F) -> Result<(), WinError>
where
    F: FnMut(WindowEvent) + 'static,
{
    HOOK_HANDLER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(handler));
    });

    let event_ranges = [
        (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND),
        (EVENT_SYSTEM_DIALOGSTART, EVENT_SYSTEM_DIALOGSTART),
        (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZESTART),
        (EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW),
        (EVENT_OBJECT_HIDE, EVENT_OBJECT_HIDE),
        (EVENT_OBJECT_DESTROY, EVENT_OBJECT_DESTROY),
        (EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE),
        (EVENT_OBJECT_CLOAKED, EVENT_OBJECT_CLOAKED),
        (EVENT_OBJECT_UNCLOAKED, EVENT_OBJECT_UNCLOAKED),
        (EVENT_SYSTEM_DESKTOPSWITCH, EVENT_SYSTEM_DESKTOPSWITCH),
    ];

    let mut hooks: Vec<HWINEVENTHOOK> = Vec::with_capacity(event_ranges.len());

    // SAFETY: `SetWinEventHook` with `WINEVENT_OUTOFCONTEXT` delivers events to `win_event_proc`
    // on this thread's message loop; every hook is removed via `UnhookWinEvent` before returning.
    unsafe {
        for (min_ev, max_ev) in event_ranges {
            let hook: HWINEVENTHOOK = SetWinEventHook(
                min_ev,
                max_ev,
                std::ptr::null_mut(),
                Some(win_event_proc),
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            );
            if hook.is_null() {
                for installed in hooks {
                    let _ = UnhookWinEvent(installed);
                }
                HOOK_HANDLER.with(|slot| *slot.borrow_mut() = None);
                return Err(WinError {
                    code: 1,
                    context: "SetWinEventHook",
                });
            }
            hooks.push(hook);
        }

        let hotkey_id: i32 = 1;
        let hotkey_registered = RegisterHotKey(
            std::ptr::null_mut(),
            hotkey_id,
            MOD_CONTROL | MOD_SHIFT | MOD_ALT | MOD_NOREPEAT,
            u32::from(b'Q'),
        ) != 0;

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if msg.message == WM_HOTKEY && msg.wParam == 1 {
                HOOK_HANDLER.with(|slot| {
                    if let Some(handler) = slot.borrow_mut().as_mut() {
                        handler(WindowEvent {
                            kind: WindowEventKind::EmergencyExit,
                            hwnd: 0,
                            pid: 0,
                            image_path: String::new(),
                            bounds: None,
                        });
                    }
                });
                PostQuitMessage(0);
                continue;
            }
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }

        if hotkey_registered {
            let _ = UnregisterHotKey(std::ptr::null_mut(), hotkey_id);
        }
        for installed in hooks {
            let _ = UnhookWinEvent(installed);
        }
    }

    HOOK_HANDLER.with(|slot| *slot.borrow_mut() = None);
    Ok(())
}

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _id_event_thread: u32,
    _event_time: u32,
) {
    if event == EVENT_SYSTEM_DESKTOPSWITCH {
        let ev = WindowEvent {
            kind: WindowEventKind::SessionLock,
            hwnd: 0,
            pid: 0,
            image_path: String::new(),
            bounds: None,
        };
        HOOK_HANDLER.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut() {
                if let Some(cb) = guard.as_mut() {
                    cb(ev);
                }
            }
        });
        return;
    }
    if hwnd.is_null() {
        return;
    }
    // Filter out child-control and caret show/hide/destroy/location noise.
    if (event == EVENT_OBJECT_LOCATIONCHANGE
        || event == EVENT_OBJECT_HIDE
        || event == EVENT_OBJECT_DESTROY
        || event == EVENT_OBJECT_SHOW
        || event == EVENT_OBJECT_CLOAKED
        || event == EVENT_OBJECT_UNCLOAKED)
        && (id_object != 0 || id_child != 0)
    {
        return;
    }

    let mut target_hwnd = hwnd;
    let mut owner_override: Option<(u32, String)> = None;

    let kind = match event {
        EVENT_SYSTEM_FOREGROUND | EVENT_SYSTEM_DIALOGSTART => WindowEventKind::Foreground,
        EVENT_OBJECT_SHOW | EVENT_OBJECT_UNCLOAKED => {
            let Some((resolved_hwnd, override_owner)) = resolve_shown_target(hwnd, event) else {
                return;
            };
            target_hwnd = resolved_hwnd;
            owner_override = override_owner;
            WindowEventKind::Shown
        }
        EVENT_OBJECT_LOCATIONCHANGE => {
            if !is_root_window(hwnd) {
                return;
            }
            WindowEventKind::LocationChanged
        }
        EVENT_OBJECT_HIDE | EVENT_OBJECT_CLOAKED => {
            if let Some(root) = uwp_core_window_root(hwnd) {
                target_hwnd = root;
                owner_override = direct_window_owner(hwnd);
            } else if !is_root_window(hwnd) {
                return;
            }
            WindowEventKind::Hidden
        }
        EVENT_OBJECT_DESTROY => {
            if let Some(root) = uwp_core_window_root(hwnd) {
                target_hwnd = root;
                owner_override = direct_window_owner(hwnd);
            } else if !is_root_window(hwnd) && unsafe { IsWindow(hwnd) } != 0 {
                // Skip live child controls; allow torn-down handles through so agent cleans up.
                return;
            }
            WindowEventKind::Destroyed
        }
        EVENT_SYSTEM_MINIMIZESTART => WindowEventKind::Minimized,
        _ => return,
    };

    let Some((pid, image_path)) = owner_override
        .or_else(|| resolve_window_owner(target_hwnd))
        .or_else(|| (kind == WindowEventKind::Destroyed).then(|| (0, String::new())))
    else {
        return;
    };
    let raw_hwnd = target_hwnd as isize;
    let bounds = if kind == WindowEventKind::Hidden
        || kind == WindowEventKind::Destroyed
        || kind == WindowEventKind::Minimized
    {
        None
    } else {
        get_window_bounds(raw_hwnd)
    };

    let ev = WindowEvent {
        kind,
        hwnd: raw_hwnd,
        pid,
        image_path,
        bounds,
    };

    HOOK_HANDLER.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            if let Some(cb) = guard.as_mut() {
                cb(ev);
            }
        }
    });
}

fn is_root_window(hwnd: HWND) -> bool {
    // SAFETY: `hwnd` is non-null; `GetAncestor` checks whether it is a root window.
    unsafe { GetAncestor(hwnd, GA_ROOT) == hwnd }
}

fn resolve_shown_target(hwnd: HWND, event: u32) -> Option<(HWND, Option<(u32, String)>)> {
    let core_root = uwp_core_window_root(hwnd);
    let (target_hwnd, owner_override) = match core_root {
        Some(root) => (root, direct_window_owner(hwnd)),
        None => (hwnd, None),
    };
    // SAFETY: `target_hwnd` is non-null; Win32 queries inspect its window flags/owner.
    let is_top_visible = unsafe {
        GetAncestor(target_hwnd, GA_ROOT) == target_hwnd
            && IsWindowVisible(target_hwnd) != 0
            && (GetWindowLongPtrW(target_hwnd, GWL_EXSTYLE)
                & isize::try_from(WS_EX_TOOLWINDOW).unwrap_or(0x80))
                == 0
            && (event == EVENT_OBJECT_UNCLOAKED
                || core_root.is_some()
                || GetForegroundWindow() == target_hwnd)
    };
    let is_dialog = is_dialog_root(target_hwnd);
    if (!is_top_visible && !is_dialog) || is_window_cloaked(target_hwnd as isize) {
        return None;
    }
    let bounds = get_window_bounds(target_hwnd as isize)?;
    if bounds.width < 100 || bounds.height < 100 {
        return None;
    }
    Some((target_hwnd, owner_override))
}

fn window_class_name(hwnd: HWND) -> Option<String> {
    let mut class_buf = [0_u16; 64];
    // SAFETY: `hwnd` is non-null and `class_buf` has capacity 64.
    let len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), 64) };
    let len = usize::try_from(len).ok().filter(|&n| n > 0)?;
    Some(String::from_utf16_lossy(&class_buf[..len]))
}

fn uwp_core_window_root(hwnd: HWND) -> Option<HWND> {
    if window_class_name(hwnd).as_deref() != Some("Windows.UI.Core.CoreWindow") {
        return None;
    }
    // SAFETY: `hwnd` is non-null; `GetAncestor` returns the root top-level owner window.
    let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
    if root.is_null() || root == hwnd {
        return None;
    }
    if window_class_name(root).as_deref() == Some("ApplicationFrameWindow") {
        Some(root)
    } else {
        None
    }
}

fn direct_window_owner(hwnd: HWND) -> Option<(u32, String)> {
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is a non-null window handle.
    unsafe {
        GetWindowThreadProcessId(hwnd, &raw mut pid);
    }
    if pid == 0 {
        return None;
    }
    let path = query_image_path(pid).ok()?;
    if path
        .to_ascii_lowercase()
        .ends_with("applicationframehost.exe")
    {
        return None;
    }
    Some((pid, path))
}

fn is_dialog_root(hwnd: HWND) -> bool {
    // SAFETY: `hwnd` is non-null; `GetAncestor` and `IsWindowVisible` inspect root visibility.
    let is_root = unsafe { GetAncestor(hwnd, GA_ROOT) == hwnd && IsWindowVisible(hwnd) != 0 };
    if !is_root {
        return false;
    }
    window_class_name(hwnd).as_deref() == Some("#32770")
}

fn resolve_window_owner(hwnd: HWND) -> Option<(u32, String)> {
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is a non-null window handle from `win_event_proc`.
    unsafe {
        GetWindowThreadProcessId(hwnd, &raw mut pid);
    }
    if pid == 0 {
        return None;
    }
    let path = query_image_path(pid).unwrap_or_default();
    if path
        .to_ascii_lowercase()
        .ends_with("applicationframehost.exe")
    {
        let mut child_state = UwpSearch {
            host_pid: pid,
            found: None,
        };
        // SAFETY: `child_state` lives on the stack for the synchronous `EnumChildWindows` call.
        unsafe {
            EnumChildWindows(
                hwnd,
                Some(enum_child_proc),
                (&raw mut child_state).cast::<isize>() as LPARAM,
            );
        }
        if let Some(found) = child_state.found {
            return Some(found);
        }
    }
    Some((pid, path))
}

struct UwpSearch {
    host_pid: u32,
    found: Option<(u32, String)>,
}

unsafe extern "system" fn enum_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam as *mut UwpSearch);
    let mut child_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &raw mut child_pid);
    if child_pid != 0 && child_pid != state.host_pid {
        if let Ok(path) = query_image_path(child_pid) {
            state.found = Some((child_pid, path));
            return 0;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_focus_repaint_hook_installs_and_drops_cleanly() {
        let hook = OwnFocusRepaintHook::install(|_hwnd| {});
        assert!(hook.is_ok());
        drop(hook);
    }
}
