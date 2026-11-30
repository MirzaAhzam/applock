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
    GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, IsWindowVisible, PostQuitMessage,
    TranslateMessage, EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE, EVENT_OBJECT_LOCATIONCHANGE,
    EVENT_OBJECT_SHOW, EVENT_SYSTEM_DIALOGSTART, EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZESTART, GA_ROOT, GWL_EXSTYLE, MSG, WINEVENT_OUTOFCONTEXT,
    WINEVENT_SKIPOWNPROCESS, WM_HOTKEY, WS_EX_TOOLWINDOW,
};

use crate::window::{get_window_bounds, WindowBounds};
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
    /// Window was hidden or closed.
    Hidden,
    /// Window started minimizing.
    Minimized,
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

thread_local! {
    static HOOK_HANDLER: RefCell<Option<WindowEventHandler>> = const { RefCell::new(None) };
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
    if hwnd.is_null() {
        return;
    }
    // Filter out child-control and caret show/hide/destroy/location noise.
    if (event == EVENT_OBJECT_LOCATIONCHANGE
        || event == EVENT_OBJECT_HIDE
        || event == EVENT_OBJECT_DESTROY
        || event == EVENT_OBJECT_SHOW)
        && (id_object != 0 || id_child != 0)
    {
        return;
    }

    let kind = match event {
        EVENT_SYSTEM_FOREGROUND | EVENT_SYSTEM_DIALOGSTART => WindowEventKind::Foreground,
        EVENT_OBJECT_SHOW => {
            // Only treat SHOW as an app-open event if it is a visible, non-tool,
            // foreground root window (prevents background message/helper popups),
            // OR a visible `#32770` system dialog (e.g., Explorer permission prompt).
            // SAFETY: `hwnd` is non-null; Win32 queries inspect its window flags/owner.
            let is_fg_root = unsafe {
                GetAncestor(hwnd, GA_ROOT) == hwnd
                    && GetForegroundWindow() == hwnd
                    && IsWindowVisible(hwnd) != 0
                    && (GetWindowLongPtrW(hwnd, GWL_EXSTYLE)
                        & isize::try_from(WS_EX_TOOLWINDOW).unwrap_or(0x80))
                        == 0
            };
            let is_dialog = is_dialog_root(hwnd);
            if !is_fg_root && !is_dialog {
                return;
            }
            let Some(b) = get_window_bounds(hwnd as isize) else {
                return;
            };
            if b.width < 100 || b.height < 100 {
                return;
            }
            WindowEventKind::Shown
        }
        EVENT_OBJECT_LOCATIONCHANGE => WindowEventKind::LocationChanged,
        EVENT_OBJECT_HIDE | EVENT_OBJECT_DESTROY => {
            // SAFETY: `hwnd` is non-null; `GetAncestor` checks whether it is a root window.
            if unsafe { GetAncestor(hwnd, GA_ROOT) } != hwnd {
                return;
            }
            WindowEventKind::Hidden
        }
        EVENT_SYSTEM_MINIMIZESTART => WindowEventKind::Minimized,
        _ => return,
    };

    let Some((pid, image_path)) = resolve_window_owner(hwnd) else {
        return;
    };
    let raw_hwnd = hwnd as isize;
    let bounds = if kind == WindowEventKind::Hidden || kind == WindowEventKind::Minimized {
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

fn is_dialog_root(hwnd: HWND) -> bool {
    let mut class_buf = [0_u16; 16];
    // SAFETY: `hwnd` is non-null; `class_buf` is valid for 16 UTF-16 units.
    let is_root = unsafe { GetAncestor(hwnd, GA_ROOT) == hwnd && IsWindowVisible(hwnd) != 0 };
    if !is_root {
        return false;
    }
    // SAFETY: `hwnd` is non-null and `class_buf` has capacity 16.
    let len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), 16) };
    let Ok(len) = usize::try_from(len) else {
        return false;
    };
    len == 6 && String::from_utf16_lossy(&class_buf[..len]) == "#32770"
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
