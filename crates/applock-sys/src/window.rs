//! Safe Win32/DWM window bounds and topmost overlay positioning helpers.

use std::cell::RefCell;
use std::mem::zeroed;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmGetWindowAttribute, DwmSetWindowAttribute, DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, InvalidateRect, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    MONITOR_DEFAULTTOPRIMARY,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    EnumChildWindows, EnumWindows, GetClassNameW, GetMessageW, GetSystemMetrics, GetWindowLongPtrW,
    GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, PostMessageW,
    PostQuitMessage, RegisterClassW, SendMessageTimeoutW, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, ShowWindowAsync, TranslateMessage, CW_USEDEFAULT, GWLP_WNDPROC,
    GWL_EXSTYLE, HWND_TOPMOST, MSG, SMTO_ABORTIFHUNG, SMTO_BLOCK, SM_CXSCREEN, SM_CYSCREEN,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW,
    SW_HIDE, SW_SHOW, WM_ACTIVATE, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_GETTEXT, WM_SETFOCUS,
    WM_SIZE, WNDCLASSW, WNDPROC, WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const WM_DISPLAYCHANGE_MSG: u32 = 0x007E;
const WM_SYSCOLORCHANGE_MSG: u32 = 0x0015;
const WM_THEMECHANGED_MSG: u32 = 0x031A;
const SIZE_MINIMIZED_STATE: usize = 1;

static OPAQUE_ORIG_PROC: AtomicIsize = AtomicIsize::new(0);
static OPAQUE_GUARDED_HWND: AtomicIsize = AtomicIsize::new(0);

type RepaintCb = Box<dyn FnMut()>;

thread_local! {
    static OPAQUE_REPAINT_CB: RefCell<Option<RepaintCb>> = const { RefCell::new(None) };
}

use crate::to_wide_null;
use crate::vault_acl::{get_root_window_hwnd, get_window_class_and_title};

/// Physical screen bounding rectangle of a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowBounds {
    /// Left coordinate in physical screen pixels.
    pub left: i32,
    /// Top coordinate in physical screen pixels.
    pub top: i32,
    /// Width in physical screen pixels.
    pub width: i32,
    /// Height in physical screen pixels.
    pub height: i32,
}

/// Extracts physical screen coordinates for `hwnd` using `DWMWA_EXTENDED_FRAME_BOUNDS`,
/// falling back to `GetWindowRect` if DWM attributes are unavailable.
#[must_use]
pub fn get_window_bounds(hwnd: isize) -> Option<WindowBounds> {
    if hwnd == 0 {
        return None;
    }
    let raw_hwnd = hwnd as HWND;
    let mut rect: RECT = unsafe { zeroed() };
    let rect_size = u32::try_from(std::mem::size_of::<RECT>()).unwrap_or(16);

    // SAFETY: `raw_hwnd` is non-zero and `rect` is valid stack storage of `size_of::<RECT>()`.
    let dwm_ok = unsafe {
        DwmGetWindowAttribute(
            raw_hwnd,
            u32::try_from(DWMWA_EXTENDED_FRAME_BOUNDS).unwrap_or(9),
            (&raw mut rect).cast(),
            rect_size,
        )
    };

    if dwm_ok != 0 {
        // SAFETY: `raw_hwnd` is non-zero and `rect` is valid stack storage.
        let rect_ok = unsafe { GetWindowRect(raw_hwnd, &raw mut rect) };
        if rect_ok == 0 {
            return None;
        }
    }

    bounds_from_rect(rect.left, rect.top, rect.right, rect.bottom)
}

#[must_use]
fn bounds_from_rect(left: i32, top: i32, right: i32, bottom: i32) -> Option<WindowBounds> {
    let width = right.saturating_sub(left);
    let height = bottom.saturating_sub(top);
    if width <= 0 || height <= 0 {
        return None;
    }
    Some(WindowBounds {
        left,
        top,
        width,
        height,
    })
}

/// Finds the first visible top-level window belonging to the current process.
#[must_use]
pub fn find_own_window_hwnd() -> Option<isize> {
    struct SearchState {
        pid: u32,
        found: isize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam as *mut SearchState);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &raw mut win_pid);
        if win_pid == state.pid && IsWindowVisible(hwnd) != 0 {
            state.found = hwnd as isize;
            return 0;
        }
        1
    }

    let mut state = SearchState {
        pid: std::process::id(),
        found: 0,
    };
    // SAFETY: `state` lives on the stack for the synchronous `EnumWindows` call.
    unsafe {
        let _ = EnumWindows(Some(enum_proc), (&raw mut state) as LPARAM);
    }
    if state.found != 0 {
        Some(state.found)
    } else {
        None
    }
}

/// Configures `hwnd` as a topmost tool window (`WS_EX_TOPMOST | WS_EX_TOOLWINDOW`) and
/// positions it to `bounds` (or hides it when `visible` is `false`).
pub fn configure_lock_overlay_hwnd(hwnd: isize, bounds: WindowBounds, visible: bool) {
    if hwnd == 0 || bounds.width <= 0 || bounds.height <= 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;

    // SAFETY: `raw_hwnd` is non-zero; `GetWindowLongPtrW`/`SetWindowLongPtrW` and
    // `SetWindowPos`/`ShowWindow` are standard Win32 window-positioning calls.
    unsafe {
        let ex_style = GetWindowLongPtrW(raw_hwnd, GWL_EXSTYLE);
        let desired = ex_style
            | isize::try_from(WS_EX_TOPMOST).unwrap_or(0)
            | isize::try_from(WS_EX_TOOLWINDOW).unwrap_or(0);
        if desired != ex_style {
            SetWindowLongPtrW(raw_hwnd, GWL_EXSTYLE, desired);
            let _ = SetWindowPos(
                raw_hwnd,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }

        if visible {
            let _ = SetWindowPos(
                raw_hwnd,
                HWND_TOPMOST,
                bounds.left,
                bounds.top,
                bounds.width,
                bounds.height,
                SWP_SHOWWINDOW,
            );
            let _ = ShowWindow(raw_hwnd, SW_SHOW);
            let _ = SetForegroundWindow(raw_hwnd);
        } else {
            let _ = ShowWindow(raw_hwnd, SW_HIDE);
        }
    }
}

/// Physical screen work area of a monitor (excluding taskbar/docked bars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorWorkArea {
    /// Left coordinate in physical screen pixels.
    pub left: i32,
    /// Top coordinate in physical screen pixels.
    pub top: i32,
    /// Width in physical screen pixels.
    pub width: i32,
    /// Height in physical screen pixels.
    pub height: i32,
}

/// Computed physical screen placement for the fixed-size lock dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedDialogPlacement {
    /// Left coordinate in physical screen pixels.
    pub left: i32,
    /// Top coordinate in physical screen pixels.
    pub top: i32,
    /// Width in physical screen pixels.
    pub width: i32,
    /// Height in physical screen pixels.
    pub height: i32,
}

/// Computes a centered physical pixel placement for a fixed logical dialog size
/// within `work_area` at `dpi` (where `96` = 100% scale).
///
/// The result is clamped so it never exceeds `work_area` and never depends on any
/// target application's window size.
#[must_use]
pub fn compute_centered_dialog_placement(
    work_area: MonitorWorkArea,
    logical_width: i32,
    logical_height: i32,
    dpi: u32,
) -> FixedDialogPlacement {
    let effective_dpi = i64::from(dpi.max(96));
    let safe_w = i64::from(logical_width.max(1));
    let safe_h = i64::from(logical_height.max(1));
    let scaled_w = i32::try_from((safe_w * effective_dpi + 48) / 96).unwrap_or(logical_width);
    let scaled_h = i32::try_from((safe_h * effective_dpi + 48) / 96).unwrap_or(logical_height);

    let area_w = work_area.width.max(1);
    let area_h = work_area.height.max(1);
    let width = scaled_w.min(area_w).max(1);
    let height = scaled_h.min(area_h).max(1);
    let left = work_area.left.saturating_add((area_w - width) / 2);
    let top = work_area.top.saturating_add((area_h - height) / 2);

    FixedDialogPlacement {
        left,
        top,
        width,
        height,
    }
}

/// Returns the monitor work area containing `target_point`, or the primary monitor work area.
#[must_use]
pub fn get_monitor_work_area(target_point: Option<(i32, i32)>) -> MonitorWorkArea {
    // SAFETY: `MonitorFromPoint` and `GetMonitorInfoW` take valid stack structs.
    unsafe {
        let hmon = match target_point {
            Some((x, y)) => MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST),
            None => MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY),
        };
        if !hmon.is_null() {
            let mut info: MONITORINFO = zeroed();
            info.cbSize = u32::try_from(std::mem::size_of::<MONITORINFO>()).unwrap_or(40);
            if GetMonitorInfoW(hmon, &raw mut info) != 0 {
                let w = info.rcWork.right.saturating_sub(info.rcWork.left);
                let h = info.rcWork.bottom.saturating_sub(info.rcWork.top);
                if w > 0 && h > 0 {
                    return MonitorWorkArea {
                        left: info.rcWork.left,
                        top: info.rcWork.top,
                        width: w,
                        height: h,
                    };
                }
            }
        }
        MonitorWorkArea {
            left: 0,
            top: 0,
            width: GetSystemMetrics(SM_CXSCREEN).max(1),
            height: GetSystemMetrics(SM_CYSCREEN).max(1),
        }
    }
}

/// Hides `hwnd` without suspending or terminating its process.
pub fn hide_window(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is non-zero; `SW_HIDE` hides the window cleanly.
    unsafe {
        let _ = ShowWindow(raw_hwnd, SW_HIDE);
    }
}

/// Closes an application window cleanly via `WM_CLOSE` after hiding it.
pub fn close_app_window_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is non-zero; `ShowWindowAsync` and `PostMessageW` ignore invalid handles.
    unsafe {
        let _ = ShowWindowAsync(raw_hwnd, SW_HIDE);
        let _ = PostMessageW(raw_hwnd, WM_CLOSE, 0, 0);
    }
}

/// Returns `true` if `hwnd` is cloaked by DWM (for example a suspended UWP window).
#[must_use]
pub fn is_window_cloaked(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    let mut cloaked: u32 = 0;
    let size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `cloaked` is a valid stack `u32` of `size` bytes.
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd as HWND,
            u32::try_from(DWMWA_CLOAKED).unwrap_or(14),
            (&raw mut cloaked).cast(),
            size,
        )
    };
    hr == 0 && cloaked != 0
}

/// Returns `true` when `hwnd` still exists, is visible, not minimized, and not DWM-cloaked.
#[must_use]
pub fn is_window_alive_and_visible(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: Win32 window state queries safely validate `raw_hwnd`.
    let visible_not_iconic = unsafe {
        IsWindow(raw_hwnd) != 0 && IsWindowVisible(raw_hwnd) != 0 && IsIconic(raw_hwnd) == 0
    };
    visible_not_iconic && !is_window_cloaked(hwnd)
}

/// Returns `true` when the root window of `hwnd` is a File Explorer folder window
/// (`CabinetWClass` or `ExploreWClass`), excluding desktop and taskbar shell windows.
#[must_use]
pub fn is_file_explorer_window(hwnd: isize) -> bool {
    let root = get_root_window_hwnd(hwnd);
    let Some((class_name, _)) = get_window_class_and_title(root) else {
        return false;
    };
    class_name == "CabinetWClass" || class_name == "ExploreWClass"
}

/// Snapshot of a visible File Explorer folder window (`CabinetWClass` or `ExploreWClass`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerWindowSnapshot {
    /// Window handle (`HWND` as `isize`).
    pub hwnd: isize,
    /// Top-level Explorer window title.
    pub title: String,
    /// Filesystem paths extracted from child address controls, if exposed.
    pub address_paths: Vec<String>,
}

/// Extracts a clean filesystem path (drive root `X:\...` or UNC `\\...`) from an Explorer
/// address bar label such as `"Address: D:\\Private\\Tax"`.
#[must_use]
pub fn extract_address_path_from_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    for (idx, _) in trimmed.char_indices() {
        let rest = trimmed.get(idx..)?;
        let mut chars = rest.chars();
        let first = chars.next()?;
        let second = chars.next()?;
        let third = chars.next();
        if first.is_ascii_alphabetic() && second == ':' && third == Some('\\') {
            if rest.len() == 3 {
                return Some(rest.to_string());
            }
            return Some(rest.trim_end_matches(['\\', '/']).to_string());
        }
        if first == '\\' && second == '\\' {
            return Some(rest.trim_end_matches(['\\', '/']).to_string());
        }
    }
    None
}

unsafe extern "system" fn collect_explorer_child_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let paths = &mut *(lparam as *mut Vec<String>);
    let mut class_buf = [0_u16; 64];
    let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), 64);
    let Ok(clen) = usize::try_from(class_len) else {
        return 1;
    };
    let Some(class_slice) = class_buf.get(..clen).filter(|s| !s.is_empty()) else {
        return 1;
    };
    let class_name = String::from_utf16_lossy(class_slice);
    if class_name != "ToolbarWindow32" && class_name != "Edit" {
        return 1;
    }
    let mut text_buf = [0_u16; 512];
    let mut written: usize = 0;
    let ok = SendMessageTimeoutW(
        hwnd,
        WM_GETTEXT,
        text_buf.len(),
        text_buf.as_mut_ptr() as isize,
        SMTO_ABORTIFHUNG | SMTO_BLOCK,
        50,
        &raw mut written,
    );
    if ok != 0 && written > 0 {
        let end = written.min(text_buf.len());
        if let Some(slice) = text_buf.get(..end) {
            let text = String::from_utf16_lossy(slice);
            if let Some(p) = extract_address_path_from_text(&text) {
                if !paths
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&p))
                {
                    paths.push(p);
                }
            }
        }
    }
    1
}

unsafe extern "system" fn collect_explorer_window_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let raw = hwnd as isize;
    let Some((class_name, title)) = get_window_class_and_title(raw) else {
        return 1;
    };
    if class_name != "CabinetWClass" && class_name != "ExploreWClass" {
        return 1;
    }
    let mut address_paths = Vec::new();
    let ptr = (&raw mut address_paths) as LPARAM;
    let _ = EnumChildWindows(hwnd, Some(collect_explorer_child_cb), ptr);
    let out = &mut *(lparam as *mut Vec<ExplorerWindowSnapshot>);
    out.push(ExplorerWindowSnapshot {
        hwnd: raw,
        title,
        address_paths,
    });
    1
}

/// Enumerates visible top-level File Explorer folder windows and their current folder paths.
#[must_use]
pub fn enumerate_explorer_windows() -> Vec<ExplorerWindowSnapshot> {
    let mut out = Vec::new();
    let ptr = (&raw mut out) as LPARAM;
    // SAFETY: `collect_explorer_window_cb` reads `out` synchronously before `EnumWindows` returns.
    unsafe {
        let _ = EnumWindows(Some(collect_explorer_window_cb), ptr);
    }
    out
}

/// Invalidates the client region of `hwnd` without triggering a premature synchronous `WM_PAINT`
/// before `winit`/`softbuffer` renders its next frame.
pub fn force_window_repaint(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is non-zero; null rect invalidates the entire client area without erase.
    unsafe {
        let _ = InvalidateRect(raw_hwnd, ptr::null(), 0);
    }
}

/// Ensures `hwnd` is strictly opaque (`WS_EX_LAYERED` and `WS_EX_TRANSPARENT` cleared).
#[must_use]
pub fn ensure_opaque_window(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is validated with `IsWindow`; clears layered/transparent extended flags.
    unsafe {
        if IsWindow(raw_hwnd) == 0 {
            return false;
        }
        let ex_style = GetWindowLongPtrW(raw_hwnd, GWL_EXSTYLE);
        let disallowed = isize::try_from(WS_EX_LAYERED | WS_EX_TRANSPARENT).unwrap_or(0x0008_0020);
        let cleaned = ex_style & !disallowed;
        if cleaned != ex_style {
            SetWindowLongPtrW(raw_hwnd, GWL_EXSTYLE, cleaned);
            let _ = SetWindowPos(
                raw_hwnd,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
        true
    }
}

unsafe extern "system" fn opaque_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_ERASEBKGND {
        return 1;
    }
    let notify = match msg {
        WM_ACTIVATE => (wparam & 0xFFFF) != 0,
        WM_SIZE => wparam != SIZE_MINIMIZED_STATE,
        WM_SETFOCUS | WM_DISPLAYCHANGE_MSG | WM_SYSCOLORCHANGE_MSG | WM_THEMECHANGED_MSG => true,
        _ => false,
    };
    if notify {
        OPAQUE_REPAINT_CB.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut() {
                if let Some(cb) = guard.as_mut() {
                    cb();
                }
            }
        });
    }
    let orig = OPAQUE_ORIG_PROC.load(Ordering::Acquire);
    if msg == WM_DESTROY && OPAQUE_GUARDED_HWND.load(Ordering::Acquire) == hwnd as isize {
        if orig != 0 {
            let _ = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, orig);
        }
        OPAQUE_ORIG_PROC.store(0, Ordering::Release);
        OPAQUE_GUARDED_HWND.store(0, Ordering::Release);
        OPAQUE_REPAINT_CB.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut() {
                *guard = None;
            }
        });
    }
    if orig != 0 {
        // SAFETY: `orig` was returned by `SetWindowLongPtrW(GWLP_WNDPROC)` for this `hwnd`.
        let prev_proc: WNDPROC = std::mem::transmute::<isize, WNDPROC>(orig);
        CallWindowProcW(prev_proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Strips transparent/layered styles from `hwnd` and installs a Win32 subclass that swallows
/// `WM_ERASEBKGND` and invokes `on_repaint` on restore, resize, focus, display, and theme changes.
#[must_use]
pub fn install_opaque_window_guard<F>(hwnd: isize, on_repaint: F) -> bool
where
    F: FnMut() + 'static,
{
    if !ensure_opaque_window(hwnd) {
        return false;
    }
    OPAQUE_REPAINT_CB.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = Some(Box::new(on_repaint));
        }
    });
    if OPAQUE_GUARDED_HWND.load(Ordering::Acquire) == hwnd {
        return true;
    }
    let raw_hwnd = hwnd as HWND;
    let proc_bytes = (opaque_subclass_proc as usize).to_ne_bytes();
    let new_proc = isize::from_ne_bytes(proc_bytes);
    // SAFETY: `raw_hwnd` passed `IsWindow`; `opaque_subclass_proc` delegates unknown messages via
    // `CallWindowProcW` and restores the previous `WNDPROC` on `WM_DESTROY`.
    let orig = unsafe { SetWindowLongPtrW(raw_hwnd, GWLP_WNDPROC, new_proc) };
    if orig == 0 {
        return false;
    }
    OPAQUE_ORIG_PROC.store(orig, Ordering::Release);
    OPAQUE_GUARDED_HWND.store(hwnd, Ordering::Release);
    true
}

/// Restores `hwnd` and brings it to the foreground.
pub fn show_and_focus_window(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is non-zero; `SW_SHOW` and `SetForegroundWindow` restore visibility.
    unsafe {
        let _ = ShowWindow(raw_hwnd, SW_SHOW);
        let _ = SetForegroundWindow(raw_hwnd);
    }
}

/// Requests Windows 11 rounded corners via DWM; safely no-ops on Windows 10.
pub fn apply_rounded_corners(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    let preference = u32::try_from(DWMWCP_ROUND).unwrap_or(2);
    let size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `raw_hwnd` is non-zero and `preference` is a valid stack `u32` of `size` bytes.
    let _ = unsafe {
        DwmSetWindowAttribute(
            raw_hwnd,
            u32::try_from(DWMWA_WINDOW_CORNER_PREFERENCE).unwrap_or(33),
            (&raw const preference).cast(),
            size,
        )
    };
}

/// Centers `hwnd` in the target monitor's work area at the given logical size and DPI,
/// sets it topmost, shows it, and brings it to foreground.
pub fn activate_centered_dialog(
    hwnd: isize,
    target_point: Option<(i32, i32)>,
    logical_width: i32,
    logical_height: i32,
    dpi: u32,
) {
    if hwnd == 0 || logical_width <= 0 || logical_height <= 0 {
        return;
    }
    apply_rounded_corners(hwnd);
    let work_area = get_monitor_work_area(target_point);
    let p = compute_centered_dialog_placement(work_area, logical_width, logical_height, dpi);
    configure_lock_overlay_hwnd(
        hwnd,
        WindowBounds {
            left: p.left,
            top: p.top,
            width: p.width,
            height: p.height,
        },
        true,
    );
}

/// Centers `hwnd` on the primary monitor at 96 DPI, sets it topmost, and brings it to foreground.
pub fn activate_center_window(hwnd: isize, width: i32, height: i32) {
    activate_centered_dialog(hwnd, None, width, height, 96);
}

unsafe extern "system" fn test_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Opens a minimal visible Win32 top-level window for test harnesses, invokes `on_ready(hwnd)`,
/// and runs the message loop until `WM_CLOSE` destroys the window.
pub fn run_basic_test_window<F>(title: &str, on_ready: F) -> bool
where
    F: FnOnce(isize),
{
    let class_name = to_wide_null("AppLockTestWindowClass");
    let title_w = to_wide_null(title);
    // SAFETY: `GetModuleHandleW(null)` returns the current module handle; class & title buffers
    // are null-terminated UTF-16 slices live for the duration of the calls.
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(test_wnd_proc),
            hInstance: hinst,
            lpszClassName: class_name.as_ptr(),
            ..zeroed()
        };
        let _ = RegisterClassW(&raw const wc);
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            320,
            200,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null(),
        );
        if hwnd.is_null() {
            return false;
        }
        on_ready(hwnd as isize);
        let mut msg: MSG = zeroed();
        while GetMessageW(&raw mut msg, ptr::null_mut(), 0, 0) > 0 {
            let _ = TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_bounds_rejects_null_and_empty_rects() {
        assert!(get_window_bounds(0).is_none());
        assert!(!is_window_cloaked(0));
        assert!(!is_window_alive_and_visible(0));
        assert!(!is_file_explorer_window(0));
        assert!(bounds_from_rect(100, 100, 100, 200).is_none());
        assert!(bounds_from_rect(100, 100, 50, 200).is_none());
        assert_eq!(
            bounds_from_rect(10, 20, 410, 320),
            Some(WindowBounds {
                left: 10,
                top: 20,
                width: 400,
                height: 300,
            })
        );
    }

    #[test]
    fn small_monitor_clamps_dialog_inside_work_area() {
        let small = MonitorWorkArea {
            left: 0,
            top: 0,
            width: 400,
            height: 280,
        };
        let p = compute_centered_dialog_placement(small, 440, 320, 96);
        assert_eq!(p.width, 400);
        assert_eq!(p.height, 280);
        assert_eq!(p.left, 0);
        assert_eq!(p.top, 0);
    }

    #[test]
    fn large_monitor_centers_dialog_in_work_area() {
        let large = MonitorWorkArea {
            left: 0,
            top: 0,
            width: 2560,
            height: 1400,
        };
        let p = compute_centered_dialog_placement(large, 440, 320, 96);
        assert_eq!(p.width, 440);
        assert_eq!(p.height, 320);
        assert_eq!(p.left, (2560 - 440) / 2);
        assert_eq!(p.top, (1400 - 320) / 2);
    }

    #[test]
    fn dpi_100_150_200_300_scaling_preserves_logical_size() {
        let uhd = MonitorWorkArea {
            left: 0,
            top: 0,
            width: 3840,
            height: 2100,
        };
        let p100 = compute_centered_dialog_placement(uhd, 440, 320, 96);
        let p150 = compute_centered_dialog_placement(uhd, 440, 320, 144);
        let p200 = compute_centered_dialog_placement(uhd, 440, 320, 192);
        let p300 = compute_centered_dialog_placement(uhd, 440, 320, 288);
        assert_eq!((p100.width, p100.height), (440, 320));
        assert_eq!((p150.width, p150.height), (660, 480));
        assert_eq!((p200.width, p200.height), (880, 640));
        assert_eq!((p300.width, p300.height), (1320, 960));
    }

    #[test]
    fn negative_coordinates_second_monitor_centers_correctly() {
        let left_monitor = MonitorWorkArea {
            left: -1920,
            top: 0,
            width: 1920,
            height: 1040,
        };
        let p = compute_centered_dialog_placement(left_monitor, 440, 320, 144);
        assert_eq!(p.width, 660);
        assert_eq!(p.height, 480);
        assert_eq!(p.left, -1920 + (1920 - 660) / 2);
        assert_eq!(p.top, (1040 - 480) / 2);
    }

    #[test]
    fn placement_is_independent_of_target_app_rect() {
        let monitor = MonitorWorkArea {
            left: 0,
            top: 0,
            width: 1920,
            height: 1040,
        };
        let small_app = WindowBounds {
            left: 50,
            top: 50,
            width: 200,
            height: 120,
        };
        let max_app = WindowBounds {
            left: 0,
            top: 0,
            width: 1920,
            height: 1040,
        };
        assert_ne!(small_app.width, max_app.width);
        let a = compute_centered_dialog_placement(monitor, 440, 320, 120);
        let b = compute_centered_dialog_placement(monitor, 440, 320, 120);
        assert_eq!(a, b);
        assert_ne!(a.width, small_app.width);
        assert_ne!(a.width, max_app.width);
    }

    #[test]
    fn basic_test_window_opens_and_closes_gracefully() {
        let ok = run_basic_test_window("AppLock Unit Test Window", |hwnd| {
            assert_ne!(hwnd, 0);
            close_app_window_hwnd(hwnd);
        });
        assert!(ok);
    }

    #[test]
    fn ensure_opaque_window_strips_layered_and_transparent_styles() {
        let ok = run_basic_test_window("AppLock Opaque Test Window", |hwnd| {
            // SAFETY: Valid `hwnd` created on this thread inside `run_basic_test_window`.
            unsafe {
                let raw = hwnd as HWND;
                let cur = GetWindowLongPtrW(raw, GWL_EXSTYLE);
                let layered = isize::try_from(WS_EX_LAYERED).unwrap_or(0x0008_0000);
                let _ = SetWindowLongPtrW(raw, GWL_EXSTYLE, cur | layered);
                assert_ne!(GetWindowLongPtrW(raw, GWL_EXSTYLE) & layered, 0);
                assert!(ensure_opaque_window(hwnd));
                assert_eq!(GetWindowLongPtrW(raw, GWL_EXSTYLE) & layered, 0);
                assert!(install_opaque_window_guard(hwnd, || {}));
                let erased = windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW(
                    raw,
                    WM_ERASEBKGND,
                    0,
                    0,
                );
                assert_eq!(erased, 1);
            }
            close_app_window_hwnd(hwnd);
        });
        assert!(ok);
    }

    #[test]
    fn extract_address_path_handles_localized_prefixes_and_roots() {
        assert_eq!(
            extract_address_path_from_text(r"Address: D:\Private\Tax\").as_deref(),
            Some(r"D:\Private\Tax")
        );
        assert_eq!(
            extract_address_path_from_text(r"پتہ: C:\").as_deref(),
            Some(r"C:\")
        );
        assert_eq!(
            extract_address_path_from_text(r"Address: \\fileserver\team\docs\").as_deref(),
            Some(r"\\fileserver\team\docs")
        );
        assert_eq!(extract_address_path_from_text("Quick access"), None);
    }
}
