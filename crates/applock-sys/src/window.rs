//! Safe Win32/DWM window bounds and topmost overlay positioning helpers.

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};

use windows_sys::core::{BOOL, GUID};
use windows_sys::Win32::Foundation::{
    FreeLibrary, ERROR_SUCCESS, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{
    DwmGetWindowAttribute, DwmSetWindowAttribute, DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, FillRect, GetDC, GetMonitorInfoW, InvalidateRect,
    MonitorFromPoint, ReleaseDC, SetDIBitsToDevice, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HDC, MONITORINFO, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY, RGBQUAD,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{
    SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_FLUSH, SHCNF_IDLIST, SHCNF_PATHW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CallWindowProcW, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyWindow, DispatchMessageW, EnumChildWindows, EnumWindows, GetClassNameW, GetClientRect,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, GetWindowThreadProcessId,
    IsIconic, IsWindow, IsWindowVisible, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
    SendMessageTimeoutW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, ShowWindowAsync, TranslateMessage, CW_USEDEFAULT, GWLP_WNDPROC, GWL_EXSTYLE, HICON,
    HWND_NOTOPMOST, HWND_TOPMOST, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_LOADFROMFILE, LR_SHARED,
    MSG, SMTO_ABORTIFHUNG, SMTO_BLOCK, SM_CXICON, SM_CXSCREEN, SM_CXSMICON, SM_CYICON, SM_CYSCREEN,
    SM_CYSMICON, SWP_FRAMECHANGED, SWP_HIDEWINDOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, SW_SHOW, WM_ACTIVATE, WM_CLOSE, WM_DESTROY,
    WM_ERASEBKGND, WM_GETTEXT, WM_SETFOCUS, WM_SETICON, WM_SIZE, WNDCLASSW, WNDPROC, WS_EX_LAYERED,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const WM_PAINT_MSG: u32 = 0x000F;
const WM_SHOWWINDOW_MSG: u32 = 0x0018;
const WM_SETTINGCHANGE_MSG: u32 = 0x001A;
const WM_DISPLAYCHANGE_MSG: u32 = 0x007E;
const WM_SYSCOLORCHANGE_MSG: u32 = 0x0015;
const WM_POWERBROADCAST_MSG: u32 = 0x0218;
const WM_WTSSESSION_CHANGE_MSG: u32 = 0x02B1;
const WM_DPICHANGED_MSG: u32 = 0x02E0;
const WM_THEMECHANGED_MSG: u32 = 0x031A;
const WM_DWMCOMPOSITIONCHANGED_MSG: u32 = 0x031E;
const PBT_APMRESUMESUSPEND_WPARAM: usize = 7;
const PBT_APMRESUMEAUTOMATIC_WPARAM: usize = 18;
const SIZE_MINIMIZED_STATE: usize = 1;
const EX_STYLE_NOREDIRECTIONBITMAP: u32 = 0x0020_0000;
const DWM_USE_HOSTBACKDROPBRUSH_ATTR: u32 = 17;
const DWM_SYSTEMBACKDROP_TYPE_ATTR: u32 = 38;
const DWM_BACKDROP_NONE: u32 = 1;

static OPAQUE_ORIG_PROC: AtomicIsize = AtomicIsize::new(0);
static OPAQUE_GUARDED_HWND: AtomicIsize = AtomicIsize::new(0);
static OPAQUE_MODE: AtomicU8 = AtomicU8::new(0);
static OPAQUE_DARK_THEME: AtomicBool = AtomicBool::new(false);
static GDI_PAINT_PENDING: AtomicBool = AtomicBool::new(false);

/// Rendering diagnostic mode selected for `applock-manager` (`--render-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenderMode {
    /// Baseline guard: strip layered/transparent flags and queue repaint on focus/size/theme.
    #[default]
    Default,
    /// Strict Win32/DWM opaqueness: disable Win11 backdrop, paint solid theme brush on erase, and handle DPI/DWM/sleep/session events.
    Opaque,
    /// Strict `Opaque` guard plus forced `WM_PAINT` wakeup and explicit Win32 GDI `SetDIBitsToDevice` pixel blitting.
    GdiFallback,
}

impl RenderMode {
    const fn as_u8(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Opaque => 1,
            Self::GdiFallback => 2,
        }
    }
}

/// Updates the solid GDI background brush color used on `WM_ERASEBKGND` in `Opaque`/`GdiFallback` modes.
pub fn set_opaque_window_theme_dark(dark: bool) {
    OPAQUE_DARK_THEME.store(dark, Ordering::Release);
}

/// Clears the coalesced `WM_PAINT` pending flag once an async repaint completes.
pub fn clear_gdi_paint_pending() {
    GDI_PAINT_PENDING.store(false, Ordering::Release);
}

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
    ensure_opaque_window_with_mode(hwnd, false)
}

/// Ensures `hwnd` is strictly opaque, optionally stripping `WS_EX_NOREDIRECTIONBITMAP`
/// and disabling Windows 11 DWM backdrop attributes when `strict_dwm` is `true`.
#[must_use]
pub fn ensure_opaque_window_with_mode(hwnd: isize, strict_dwm: bool) -> bool {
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
        let mut mask = WS_EX_LAYERED | WS_EX_TRANSPARENT;
        if strict_dwm {
            mask |= EX_STYLE_NOREDIRECTIONBITMAP;
        }
        let disallowed = isize::try_from(mask).unwrap_or(0x0028_0020);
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
        if strict_dwm {
            let host_backdrop: u32 = 0;
            let backdrop_none: u32 = DWM_BACKDROP_NONE;
            let sz = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
            let _ = DwmSetWindowAttribute(
                raw_hwnd,
                DWM_USE_HOSTBACKDROPBRUSH_ATTR,
                (&raw const host_backdrop).cast(),
                sz,
            );
            let _ = DwmSetWindowAttribute(
                raw_hwnd,
                DWM_SYSTEMBACKDROP_TYPE_ATTR,
                (&raw const backdrop_none).cast(),
                sz,
            );
        }
        true
    }
}

unsafe fn paint_solid_erase_background(hwnd: HWND, wparam: WPARAM) {
    let hdc = wparam as HDC;
    if hdc.is_null() {
        return;
    }
    let mut rc: RECT = zeroed();
    if GetClientRect(hwnd, &raw mut rc) == 0 {
        return;
    }
    // Win32 COLORREF is `0x00BBGGRR`: `#0E0F0C` (dark) vs `#ECE8DF` (light).
    let color = if OPAQUE_DARK_THEME.load(Ordering::Acquire) {
        0x000C_0F0E_u32
    } else {
        0x00DF_E8EC_u32
    };
    let brush = CreateSolidBrush(color);
    if !brush.is_null() {
        let _ = FillRect(hdc, &raw const rc, brush);
        let _ = DeleteObject(brush.cast());
    }
}

fn should_notify_for_message(mode: u8, msg: u32, wparam: WPARAM) -> bool {
    match msg {
        WM_ACTIVATE => (wparam & 0xFFFF) != 0,
        WM_SIZE => wparam != SIZE_MINIMIZED_STATE,
        WM_SETFOCUS
        | WM_DISPLAYCHANGE_MSG
        | WM_SYSCOLORCHANGE_MSG
        | WM_THEMECHANGED_MSG
        | WM_SETTINGCHANGE_MSG => true,
        WM_DPICHANGED_MSG | WM_DWMCOMPOSITIONCHANGED_MSG | WM_WTSSESSION_CHANGE_MSG => mode >= 1,
        WM_SHOWWINDOW_MSG => mode >= 1 && wparam != 0,
        WM_POWERBROADCAST_MSG => {
            mode >= 1
                && matches!(
                    wparam,
                    PBT_APMRESUMESUSPEND_WPARAM | PBT_APMRESUMEAUTOMATIC_WPARAM
                )
        }
        WM_PAINT_MSG => mode >= 2 && !GDI_PAINT_PENDING.swap(true, Ordering::AcqRel),
        _ => false,
    }
}

unsafe extern "system" fn opaque_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let mode = OPAQUE_MODE.load(Ordering::Acquire);
    if msg == WM_ERASEBKGND {
        if mode >= 1 {
            paint_solid_erase_background(hwnd, wparam);
        }
        return 1;
    }
    if should_notify_for_message(mode, msg, wparam) {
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

/// Strips transparent/layered styles from `hwnd` and installs the baseline Win32 subclass guard.
#[must_use]
pub fn install_opaque_window_guard<F>(hwnd: isize, on_repaint: F) -> bool
where
    F: FnMut() + 'static,
{
    install_opaque_window_guard_with_mode(hwnd, RenderMode::Default, on_repaint)
}

/// Strips transparent/layered styles (plus DWM backdrop attributes when not `Default`) and
/// installs the Win32 subclass guard configured for `mode`.
#[must_use]
pub fn install_opaque_window_guard_with_mode<F>(
    hwnd: isize,
    mode: RenderMode,
    on_repaint: F,
) -> bool
where
    F: FnMut() + 'static,
{
    let strict_dwm = !matches!(mode, RenderMode::Default);
    if !ensure_opaque_window_with_mode(hwnd, strict_dwm) {
        return false;
    }
    OPAQUE_MODE.store(mode.as_u8(), Ordering::Release);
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

/// Blits an RGBA8 frame directly onto `hwnd`'s client DC using Win32 `SetDIBitsToDevice`,
/// forcing every pixel's alpha byte to `0xFF` so DWM never treats any pixel as transparent.
#[must_use]
pub fn blit_rgba_opaque_gdi(hwnd: isize, width: u32, height: u32, rgba: &[u8]) -> bool {
    if hwnd == 0 || width == 0 || height == 0 {
        return false;
    }
    let Some(pixel_count) = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
    else {
        return false;
    };
    if pixel_count.checked_mul(4) != Some(rgba.len()) {
        return false;
    }
    let (Ok(bi_width), Ok(bi_height)) = (i32::try_from(width), i32::try_from(height)) else {
        return false;
    };
    let mut bgra: Vec<u32> = Vec::with_capacity(pixel_count);
    for px in rgba.chunks_exact(4) {
        if let [r, g, b, _] = px {
            let word =
                (0xFF_u32 << 24) | (u32::from(*r) << 16) | (u32::from(*g) << 8) | u32::from(*b);
            bgra.push(word);
        }
    }
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
            biWidth: bi_width,
            biHeight: 0_i32.saturating_sub(bi_height),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is validated with `IsWindow`; `bgra` holds `width * height` `u32` pixels
    // and `ReleaseDC` always pairs with `GetDC`.
    unsafe {
        if IsWindow(raw_hwnd) == 0 {
            return false;
        }
        let hdc = GetDC(raw_hwnd);
        if hdc.is_null() {
            return false;
        }
        let scanlines = SetDIBitsToDevice(
            hdc,
            0,
            0,
            width,
            height,
            0,
            0,
            0,
            height,
            bgra.as_ptr().cast(),
            &raw const bmi,
            DIB_RGB_COLORS,
        );
        let _ = ReleaseDC(raw_hwnd, hdc);
        scanlines > 0
    }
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

/// Temporarily drops `HWND_TOPMOST` and allows Windows Security / `CredentialUIBroker`
/// processes to take foreground activation above `hwnd` while a Windows Hello prompt is active.
pub fn prepare_hwnd_for_hello_prompt(hwnd: isize) {
    const ASFW_ANY: u32 = u32::MAX;
    // SAFETY: `AllowSetForegroundWindow(ASFW_ANY)` is valid for any process; if `hwnd` is a live
    // window, `SetWindowPos(HWND_NOTOPMOST)` yields z-order so the OS Hello modal cannot trap behind it.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        if hwnd != 0 {
            let raw_hwnd = hwnd as HWND;
            if IsWindow(raw_hwnd) != 0 {
                let _ = SetWindowPos(
                    raw_hwnd,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
                let _ = SetForegroundWindow(raw_hwnd);
            }
        }
    }
}

/// Drops `HWND_TOPMOST`, hides `hwnd` (`SW_HIDE`) so it never covers or competes with
/// Windows Hello, and allows Windows Security / `CredentialUIBroker` to take foreground focus.
pub fn hide_hwnd_for_hello_prompt(hwnd: isize) {
    const ASFW_ANY: u32 = u32::MAX;
    // SAFETY: `AllowSetForegroundWindow(ASFW_ANY)` is valid for any process; if `hwnd` is a live
    // window, dropping `HWND_TOPMOST` and hiding it guarantees Hello appears in the foreground alone.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        if hwnd != 0 {
            let raw_hwnd = hwnd as HWND;
            if IsWindow(raw_hwnd) != 0 {
                let _ = SetWindowPos(
                    raw_hwnd,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_HIDEWINDOW,
                );
                let _ = ShowWindow(raw_hwnd, SW_HIDE);
            }
        }
    }
}

const WINDOWS_PERSONALIZE_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
const APPS_USE_LIGHT_THEME_VALUE: &str = "AppsUseLightTheme";
const APPLOCK_USER_SUBKEY: &str = r"Software\AppLock";
const APPLOCK_THEME_MODE_VALUE: &str = "ThemeMode";
const APPLOCK_APP_ICON_VALUE: &str = "AppIcon";

static DYNAMIC_SMALL_ICON: AtomicIsize = AtomicIsize::new(0);
static DYNAMIC_BIG_ICON: AtomicIsize = AtomicIsize::new(0);

static CLSID_SHELL_LINK: GUID = GUID {
    data1: 0x0002_1401,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
static IID_ISHELL_LINK_W: GUID = GUID {
    data1: 0x0002_14F9,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
static IID_IPERSIST_FILE: GUID = GUID {
    data1: 0x0000_010B,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const COINIT_APARTMENTTHREADED_VAL: u32 = 0x2;
const CLSCTX_INPROC_SERVER_VAL: u32 = 0x1;
const STGM_READWRITE_VAL: u32 = 0x0000_0002;

fn read_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` receives an open handle only on `ERROR_SUCCESS`.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &raw mut hkey,
        )
    };
    if open_status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let mut data: u32 = 0;
    let mut data_size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    let mut reg_type: u32 = 0;
    // SAFETY: `hkey` is open; `value_w` is null-terminated and `data` holds 4 initialized bytes.
    let q_status = unsafe {
        let res = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null(),
            &raw mut reg_type,
            (&raw mut data).cast::<u8>(),
            &raw mut data_size,
        );
        let _ = RegCloseKey(hkey);
        res
    };
    if q_status == ERROR_SUCCESS && reg_type == REG_DWORD && data_size == 4 {
        Some(data)
    } else {
        None
    }
}

fn write_hkcu_dword(subkey: &str, value_name: &str, value: u32) -> bool {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated and `HKEY_CURRENT_USER` allows user-owned subkey creation.
    let create_status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &raw mut hkey,
            ptr::null_mut(),
        )
    };
    if create_status != ERROR_SUCCESS || hkey.is_null() {
        return false;
    }
    let val_size = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `hkey` is open; `value_w` is null-terminated and `value` is valid stack `u32`.
    let set_status = unsafe {
        let res = RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast::<u8>(),
            val_size,
        );
        let _ = RegCloseKey(hkey);
        res
    };
    set_status == ERROR_SUCCESS
}

/// Reads the current Windows per-user app theme (`AppsUseLightTheme`: `0` = dark, `1` = light).
#[must_use]
pub fn read_windows_apps_use_dark_theme() -> bool {
    matches!(
        read_hkcu_dword(WINDOWS_PERSONALIZE_SUBKEY, APPS_USE_LIGHT_THEME_VALUE),
        Some(0)
    )
}

/// Reads the user's explicit `AppLock` theme choice (`ThemeMode`: `1` = dark, `0` = light), if saved.
#[must_use]
pub fn read_saved_theme_override() -> Option<bool> {
    match read_hkcu_dword(APPLOCK_USER_SUBKEY, APPLOCK_THEME_MODE_VALUE) {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

/// Persists the user's explicit theme toggle choice (`HKCU\Software\AppLock\ThemeMode`).
#[must_use]
pub fn save_theme_override(dark: bool) -> bool {
    write_hkcu_dword(
        APPLOCK_USER_SUBKEY,
        APPLOCK_THEME_MODE_VALUE,
        u32::from(dark),
    )
}

/// Resolves theme precedence cleanly: CLI override > saved user override > Windows system theme.
#[must_use]
pub const fn select_effective_dark_theme(
    cli_override: Option<bool>,
    saved_override: Option<bool>,
    system_dark: bool,
) -> bool {
    if let Some(cli) = cli_override {
        return cli;
    }
    if let Some(saved) = saved_override {
        return saved;
    }
    system_dark
}

/// Resolves the effective dark-mode boolean for Manager and `LockUI` from CLI, HKCU override, or Windows theme.
#[must_use]
pub fn resolve_effective_dark_theme(cli_override: Option<bool>) -> bool {
    select_effective_dark_theme(
        cli_override,
        read_saved_theme_override(),
        read_windows_apps_use_dark_theme(),
    )
}

fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` receives a valid handle only on `ERROR_SUCCESS`.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &raw mut hkey,
        )
    };
    if open_status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let mut buf = [0_u16; 128];
    let mut byte_len = u32::try_from(std::mem::size_of_val(&buf)).unwrap_or(256);
    let mut reg_type: u32 = 0;
    // SAFETY: `hkey` is open and `buf` holds initialized `u16` storage matching `byte_len`.
    let q_status = unsafe {
        let res = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            ptr::null(),
            &raw mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &raw mut byte_len,
        );
        let _ = RegCloseKey(hkey);
        res
    };
    if q_status != ERROR_SUCCESS || reg_type != REG_SZ {
        return None;
    }
    let units = usize::try_from(byte_len / 2).unwrap_or(0).min(buf.len());
    let slice = buf.get(..units)?;
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16(slice.get(..trimmed_len)?).ok()
}

fn write_hkcu_string(subkey: &str, value_name: &str, value: &str) -> bool {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let data_w = to_wide_null(value);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated and `HKEY_CURRENT_USER` allows user-owned subkey writes.
    let create_status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &raw mut hkey,
            ptr::null_mut(),
        )
    };
    if create_status != ERROR_SUCCESS || hkey.is_null() {
        return false;
    }
    let Ok(byte_len) = u32::try_from(data_w.len().saturating_mul(std::mem::size_of::<u16>()))
    else {
        // SAFETY: `hkey` was just opened by `RegCreateKeyExW`.
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return false;
    };
    // SAFETY: `hkey` is open; `value_w` and `data_w` are null-terminated UTF-16 buffers.
    let set_status = unsafe {
        let res = RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr().cast::<u8>(),
            byte_len,
        );
        let _ = RegCloseKey(hkey);
        res
    };
    set_status == ERROR_SUCCESS
}

/// Reads the user's selected application icon ID (`HKCU\Software\AppLock\AppIcon`), if saved.
#[must_use]
pub fn read_saved_app_icon_id() -> Option<String> {
    read_hkcu_string(APPLOCK_USER_SUBKEY, APPLOCK_APP_ICON_VALUE)
}

/// Persists the user's selected application icon ID (`HKCU\Software\AppLock\AppIcon`).
#[must_use]
pub fn save_app_icon_id(icon_id: &str) -> bool {
    write_hkcu_string(APPLOCK_USER_SUBKEY, APPLOCK_APP_ICON_VALUE, icon_id.trim())
}

/// Resolves `saved` against `valid_ids` (trimmed, ASCII case-insensitive), falling back to `default_id`.
#[must_use]
pub fn resolve_app_icon_id<'a>(
    saved: Option<&str>,
    valid_ids: &[&'a str],
    default_id: &'a str,
) -> &'a str {
    let Some(raw) = saved.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_id;
    };
    valid_ids
        .iter()
        .copied()
        .find(|cand| cand.eq_ignore_ascii_case(raw))
        .unwrap_or(default_id)
}

/// Restores `HWND_TOPMOST` and foreground focus on `hwnd` after a Windows Hello prompt completes.
pub fn restore_lock_hwnd_topmost(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is validated with `IsWindow` before restoring `HWND_TOPMOST` and focus.
    unsafe {
        if IsWindow(raw_hwnd) != 0 {
            let _ = SetWindowPos(
                raw_hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
            let _ = SetForegroundWindow(raw_hwnd);
        }
    }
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

/// Applies the current executable's embedded Win32 icon resource (group ID `1`) as both
/// the title-bar (`ICON_SMALL`) and taskbar/Alt-Tab (`ICON_BIG`) window icons.
pub fn apply_window_icon_from_exe(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as HWND;
    // SAFETY: `raw_hwnd` is non-zero. `GetModuleHandleW(null)` returns the current module handle,
    // `without_provenance(1)` encodes Win32 integer resource ID `1`, and `LR_SHARED` returns
    // shared OS-managed icon handles that require no caller destruction.
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        if hinst.is_null() {
            return;
        }
        let res_id = ptr::without_provenance::<u16>(1);
        let sm_w = GetSystemMetrics(SM_CXSMICON);
        let sm_h = GetSystemMetrics(SM_CYSMICON);
        let h_small = LoadImageW(hinst, res_id, IMAGE_ICON, sm_w, sm_h, LR_SHARED);
        if !h_small.is_null() {
            let _ = SendMessageW(
                raw_hwnd,
                WM_SETICON,
                usize::try_from(ICON_SMALL).unwrap_or(0),
                h_small as isize,
            );
        }
        let lg_w = GetSystemMetrics(SM_CXICON);
        let lg_h = GetSystemMetrics(SM_CYICON);
        let h_big = LoadImageW(hinst, res_id, IMAGE_ICON, lg_w, lg_h, LR_SHARED);
        if !h_big.is_null() {
            let _ = SendMessageW(
                raw_hwnd,
                WM_SETICON,
                usize::try_from(ICON_BIG).unwrap_or(1),
                h_big as isize,
            );
        }
    }
}

/// Loads `ico_path` via `LR_LOADFROMFILE` and applies both `ICON_SMALL` and `ICON_BIG` on `hwnd`,
/// freeing any previous dynamic icon handles loaded by earlier calls in this process.
pub fn apply_window_icon_from_ico_path(hwnd: isize, ico_path: &Path) -> bool {
    if hwnd == 0 || !ico_path.is_file() {
        return false;
    }
    let raw_hwnd = hwnd as HWND;
    let path_w = to_wide_null(&ico_path.to_string_lossy());
    // SAFETY: `raw_hwnd` is non-zero, `path_w` is null-terminated UTF-16, and previous
    // `LR_LOADFROMFILE`-owned handles are destroyed only after `WM_SETICON` replaces them.
    unsafe {
        let sm_w = GetSystemMetrics(SM_CXSMICON);
        let sm_h = GetSystemMetrics(SM_CYSMICON);
        let h_small = LoadImageW(
            ptr::null_mut(),
            path_w.as_ptr(),
            IMAGE_ICON,
            sm_w,
            sm_h,
            LR_LOADFROMFILE,
        );
        let lg_w = GetSystemMetrics(SM_CXICON);
        let lg_h = GetSystemMetrics(SM_CYICON);
        let h_big = LoadImageW(
            ptr::null_mut(),
            path_w.as_ptr(),
            IMAGE_ICON,
            lg_w,
            lg_h,
            LR_LOADFROMFILE,
        );
        if h_small.is_null() && h_big.is_null() {
            return false;
        }
        if !h_small.is_null() {
            let _ = SendMessageW(
                raw_hwnd,
                WM_SETICON,
                usize::try_from(ICON_SMALL).unwrap_or(0),
                h_small as isize,
            );
            let prev = DYNAMIC_SMALL_ICON.swap(h_small as isize, Ordering::AcqRel);
            if prev != 0 {
                let _ = DestroyIcon(prev as HICON);
            }
        }
        if !h_big.is_null() {
            let _ = SendMessageW(
                raw_hwnd,
                WM_SETICON,
                usize::try_from(ICON_BIG).unwrap_or(1),
                h_big as isize,
            );
            let prev = DYNAMIC_BIG_ICON.swap(h_big as isize, Ordering::AcqRel);
            if prev != 0 {
                let _ = DestroyIcon(prev as HICON);
            }
        }
    }
    true
}

/// Decodes a `size x size` RGBA preview buffer directly from an `.ico` file on disk.
#[must_use]
pub fn extract_ico_preview_rgba(ico_path: &Path, size: i32) -> Option<(u32, u32, Vec<u8>)> {
    if size <= 0 || !ico_path.is_file() {
        return None;
    }
    let path_w = to_wide_null(&ico_path.to_string_lossy());
    // SAFETY: `path_w` is null-terminated; `hicon` is converted and immediately destroyed.
    unsafe {
        let hicon = LoadImageW(
            ptr::null_mut(),
            path_w.as_ptr(),
            IMAGE_ICON,
            size,
            size,
            LR_LOADFROMFILE,
        );
        if hicon.is_null() {
            return None;
        }
        let rgba = crate::apps::hicon_to_rgba(hicon as HICON);
        let _ = DestroyIcon(hicon as HICON);
        rgba
    }
}

type CoInitExFn = unsafe extern "system" fn(*const c_void, u32) -> i32;
type CoCreateInstFn =
    unsafe extern "system" fn(*const GUID, *mut c_void, u32, *const GUID, *mut *mut c_void) -> i32;
type CoUninitFn = unsafe extern "system" fn();

struct OleComScope {
    dll: windows_sys::Win32::Foundation::HMODULE,
    should_uninit: bool,
    co_create: CoCreateInstFn,
    co_uninit: Option<CoUninitFn>,
}

impl Drop for OleComScope {
    fn drop(&mut self) {
        // SAFETY: `co_uninit` is resolved from live `self.dll` which stays loaded until `FreeLibrary`.
        unsafe {
            if self.should_uninit {
                if let Some(uninit) = self.co_uninit {
                    uninit();
                }
            }
            if !self.dll.is_null() {
                let _ = FreeLibrary(self.dll);
            }
        }
    }
}

fn open_ole_com_scope() -> Result<OleComScope, String> {
    let dll_w = to_wide_null("ole32.dll");
    // SAFETY: `ole32.dll` is a standard Windows system DLL; all proc names are null-terminated ASCII.
    unsafe {
        let dll = LoadLibraryW(dll_w.as_ptr());
        if dll.is_null() {
            return Err("failed to load ole32.dll".to_string());
        }
        let p_init = GetProcAddress(dll, c"CoInitializeEx".as_ptr().cast());
        let p_create = GetProcAddress(dll, c"CoCreateInstance".as_ptr().cast());
        let p_uninit = GetProcAddress(dll, c"CoUninitialize".as_ptr().cast());
        let (Some(f_init), Some(f_create)) = (p_init, p_create) else {
            let _ = FreeLibrary(dll);
            return Err("missing COM entrypoints in ole32.dll".to_string());
        };
        let co_init =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CoInitExFn>(f_init);
        let co_create =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CoCreateInstFn>(f_create);
        let co_uninit = p_uninit
            .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, CoUninitFn>(f));
        let hr = co_init(ptr::null(), COINIT_APARTMENTTHREADED_VAL);
        let rpc_changed = -2_147_417_850_i32; // RPC_E_CHANGED_MODE
        if hr < 0 && hr != rpc_changed {
            let _ = FreeLibrary(dll);
            return Err(format!("CoInitializeEx failed: 0x{hr:08X}"));
        }
        Ok(OleComScope {
            dll,
            should_uninit: hr >= 0,
            co_create,
            co_uninit,
        })
    }
}

unsafe fn com_slot<F: Copy>(obj: *mut c_void, slot: usize) -> F {
    let vtbl = *obj.cast::<*const *const c_void>();
    let fn_ptr = *vtbl.add(slot);
    std::mem::transmute_copy(&fn_ptr)
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let release: unsafe extern "system" fn(*mut c_void) -> u32 = com_slot(obj, 2);
        let _ = release(obj);
    }
}

/// Outcome of refreshing `AppLock` Start Menu and Desktop `.lnk` shortcut icons.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShortcutIconReport {
    /// Count of existing `.lnk` files whose icon location was updated.
    pub updated: usize,
    /// Count of `.lnk` files skipped due to standard-user permission limits.
    pub permission_denied: usize,
    /// Count of `.lnk` files that failed with another error.
    pub failed: usize,
}

/// Updates `IconLocation` (index `0`) on an existing `.lnk` shortcut via `IShellLinkW` + `IPersistFile`.
///
/// # Errors
///
/// Returns an error description if COM initialization, shortcut loading, icon assignment,
/// or saving fails.
pub fn update_shortcut_icon(lnk_path: &Path, ico_path: &Path) -> Result<(), String> {
    let com = open_ole_com_scope()?;
    let lnk_w = to_wide_null(&lnk_path.to_string_lossy());
    let ico_w = to_wide_null(&ico_path.to_string_lossy());

    // SAFETY: COM interface pointers follow Win32 `IShellLinkW` and `IPersistFile` vtable ABI
    // and are released before returning.
    unsafe {
        let mut shell_link: *mut c_void = ptr::null_mut();
        let hr_create = (com.co_create)(
            &raw const CLSID_SHELL_LINK,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER_VAL,
            &raw const IID_ISHELL_LINK_W,
            &raw mut shell_link,
        );
        if hr_create < 0 || shell_link.is_null() {
            return Err(format!(
                "CoCreateInstance(ShellLink) failed: 0x{hr_create:08X}"
            ));
        }

        let mut persist_file: *mut c_void = ptr::null_mut();
        let qi: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
            com_slot(shell_link, 0);
        let hr_qi = qi(
            shell_link,
            &raw const IID_IPERSIST_FILE,
            &raw mut persist_file,
        );
        if hr_qi < 0 || persist_file.is_null() {
            com_release(shell_link);
            return Err(format!(
                "QueryInterface(IPersistFile) failed: 0x{hr_qi:08X}"
            ));
        }

        let pf_load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
            com_slot(persist_file, 5);
        let hr_load = pf_load(persist_file, lnk_w.as_ptr(), STGM_READWRITE_VAL);
        if hr_load < 0 {
            com_release(persist_file);
            com_release(shell_link);
            return Err(format!("IPersistFile::Load failed: 0x{hr_load:08X}"));
        }

        let sl_set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
            com_slot(shell_link, 17);
        let hr_icon = sl_set_icon(shell_link, ico_w.as_ptr(), 0);
        if hr_icon < 0 {
            com_release(persist_file);
            com_release(shell_link);
            return Err(format!(
                "IShellLinkW::SetIconLocation failed: 0x{hr_icon:08X}"
            ));
        }

        let pf_save: unsafe extern "system" fn(*mut c_void, *const u16, BOOL) -> i32 =
            com_slot(persist_file, 6);
        let hr_save = pf_save(persist_file, lnk_w.as_ptr(), 1);
        com_release(persist_file);
        com_release(shell_link);
        if hr_save < 0 {
            return Err(format!("IPersistFile::Save failed: 0x{hr_save:08X}"));
        }

        if let Ok(event) = i32::try_from(SHCNE_UPDATEITEM) {
            SHChangeNotify(
                event,
                SHCNF_PATHW | SHCNF_FLUSH,
                lnk_w.as_ptr().cast(),
                ptr::null(),
            );
        }
    }
    Ok(())
}

/// Updates existing user and common `AppLock` Start Menu / Desktop `.lnk` shortcuts to `ico_path`.
#[must_use]
pub fn update_applock_shortcut_icons(ico_path: &Path) -> ShortcutIconReport {
    let mut report = ShortcutIconReport::default();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(app_data) = std::env::var("APPDATA") {
        candidates.push(
            PathBuf::from(app_data)
                .join(r"Microsoft\Windows\Start Menu\Programs\AppLock\AppLock Manager.lnk"),
        );
    }
    if let Ok(prog_data) = std::env::var("ProgramData") {
        candidates.push(
            PathBuf::from(prog_data)
                .join(r"Microsoft\Windows\Start Menu\Programs\AppLock\AppLock Manager.lnk"),
        );
    }
    if let Ok(user_prof) = std::env::var("USERPROFILE") {
        candidates.push(PathBuf::from(user_prof).join(r"Desktop\AppLock.lnk"));
    }
    if let Ok(public_dir) = std::env::var("PUBLIC") {
        candidates.push(PathBuf::from(public_dir).join(r"Desktop\AppLock.lnk"));
    }

    for lnk in candidates {
        if !lnk.is_file() {
            continue;
        }
        match update_shortcut_icon(&lnk, ico_path) {
            Ok(()) => report.updated += 1,
            Err(err) if err.contains("0x80070005") || err.contains("0x80030005") => {
                report.permission_denied += 1;
            }
            Err(_) => report.failed += 1,
        }
    }

    if report.updated > 0 {
        if let Ok(assoc_evt) = i32::try_from(SHCNE_ASSOCCHANGED) {
            // SAFETY: Broadcasts shell icon cache refresh after shortcut modifications.
            unsafe {
                SHChangeNotify(assoc_evt, SHCNF_IDLIST, ptr::null(), ptr::null());
            }
        }
    }
    report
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

    #[test]
    fn strict_opaque_mode_and_gdi_fallback_blit_succeed_on_hwnd() {
        let ok = run_basic_test_window("AppLock Strict GDI Test Window", |hwnd| {
            // SAFETY: Valid `hwnd` created on this thread inside `run_basic_test_window`.
            unsafe {
                let raw = hwnd as HWND;
                let noredir = isize::try_from(EX_STYLE_NOREDIRECTIONBITMAP).unwrap_or(0x0020_0000);
                let cur = GetWindowLongPtrW(raw, GWL_EXSTYLE);
                let _ = SetWindowLongPtrW(raw, GWL_EXSTYLE, cur | noredir);
                let noop = || {};
                assert!(install_opaque_window_guard_with_mode(
                    hwnd,
                    RenderMode::GdiFallback,
                    noop
                ));
                assert_eq!(GetWindowLongPtrW(raw, GWL_EXSTYLE) & noredir, 0);
                let rgba = vec![0x20_u8; 4 * 4 * 4];
                assert!(blit_rgba_opaque_gdi(hwnd, 4, 4, &rgba));
                assert!(!blit_rgba_opaque_gdi(hwnd, 0, 4, &rgba));
            }
            close_app_window_hwnd(hwnd);
        });
        assert!(ok);
    }

    #[test]
    fn theme_precedence_cli_then_saved_then_system() {
        assert!(select_effective_dark_theme(Some(true), Some(false), false));
        assert!(!select_effective_dark_theme(Some(false), Some(true), true));
        assert!(select_effective_dark_theme(None, Some(true), false));
        assert!(!select_effective_dark_theme(None, Some(false), true));
        assert!(select_effective_dark_theme(None, None, true));
        assert!(!select_effective_dark_theme(None, None, false));
    }

    #[test]
    fn hkcu_dword_read_and_write_work_on_temp_subkey() {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        let temp_subkey = r"Software\AppLock\UnitTestThemeTmp";
        assert_eq!(read_hkcu_dword(temp_subkey, "Missing"), None);
        assert!(write_hkcu_dword(temp_subkey, APPLOCK_THEME_MODE_VALUE, 1));
        assert_eq!(
            read_hkcu_dword(temp_subkey, APPLOCK_THEME_MODE_VALUE),
            Some(1)
        );
        assert!(write_hkcu_dword(temp_subkey, APPLOCK_THEME_MODE_VALUE, 0));
        assert_eq!(
            read_hkcu_dword(temp_subkey, APPLOCK_THEME_MODE_VALUE),
            Some(0)
        );
        let sub_w = to_wide_null(temp_subkey);
        // SAFETY: Deletes only the dedicated unit-test temporary HKCU subkey created above.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, sub_w.as_ptr());
        }
        assert_eq!(read_hkcu_dword(temp_subkey, APPLOCK_THEME_MODE_VALUE), None);
    }

    #[test]
    fn app_icon_preference_storage_and_invalid_fallback() {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        let valid = [
            "hooded",
            "shield_lock",
            "round_lock",
            "folder_lock",
            "fingerprint_lock",
        ];
        assert_eq!(resolve_app_icon_id(None, &valid, "hooded"), "hooded");
        assert_eq!(resolve_app_icon_id(Some(""), &valid, "hooded"), "hooded");
        assert_eq!(
            resolve_app_icon_id(Some("corrupted_value"), &valid, "hooded"),
            "hooded"
        );
        assert_eq!(
            resolve_app_icon_id(Some("  ROUND_LOCK "), &valid, "hooded"),
            "round_lock"
        );

        let temp_subkey = r"Software\AppLock\UnitTestIconTmp";
        assert_eq!(read_hkcu_string(temp_subkey, APPLOCK_APP_ICON_VALUE), None);
        assert!(write_hkcu_string(
            temp_subkey,
            APPLOCK_APP_ICON_VALUE,
            "shield_lock"
        ));
        let loaded = read_hkcu_string(temp_subkey, APPLOCK_APP_ICON_VALUE);
        assert_eq!(loaded.as_deref(), Some("shield_lock"));
        assert_eq!(
            resolve_app_icon_id(loaded.as_deref(), &valid, "hooded"),
            "shield_lock"
        );

        assert!(write_hkcu_string(
            temp_subkey,
            APPLOCK_APP_ICON_VALUE,
            "invalid_choice"
        ));
        let invalid_loaded = read_hkcu_string(temp_subkey, APPLOCK_APP_ICON_VALUE);
        assert_eq!(
            resolve_app_icon_id(invalid_loaded.as_deref(), &valid, "hooded"),
            "hooded"
        );

        let sub_w = to_wide_null(temp_subkey);
        // SAFETY: Deletes only the dedicated unit-test temporary HKCU subkey created above.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, sub_w.as_ptr());
        }
        assert_eq!(read_hkcu_string(temp_subkey, APPLOCK_APP_ICON_VALUE), None);
    }

    #[test]
    fn shortcut_icon_location_roundtrip() {
        let dir = std::env::temp_dir().join(format!("applock_lnk_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let lnk_path = dir.join("test_shortcut.lnk");
        let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("notepad.exe"));
        let ico_path = dir.join("custom_icon.ico");
        let _ = std::fs::write(&ico_path, b"stub");

        let lnk_w = to_wide_null(&lnk_path.to_string_lossy());
        let exe_w = to_wide_null(&exe_path.to_string_lossy());

        let com = match open_ole_com_scope() {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        // SAFETY: Creates a temporary `.lnk` in `%TEMP%` with `IShellLinkW`, updates it with
        // `update_shortcut_icon`, and verifies `GetIconLocation` returns `ico_path`.
        unsafe {
            let mut sl: *mut c_void = ptr::null_mut();
            let hr = (com.co_create)(
                &raw const CLSID_SHELL_LINK,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER_VAL,
                &raw const IID_ISHELL_LINK_W,
                &raw mut sl,
            );
            assert!(hr >= 0 && !sl.is_null());
            let mut pf: *mut c_void = ptr::null_mut();
            let qi: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
                com_slot(sl, 0);
            assert!(qi(sl, &raw const IID_IPERSIST_FILE, &raw mut pf) >= 0);
            let set_path: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
                com_slot(sl, 20);
            assert!(set_path(sl, exe_w.as_ptr()) >= 0);
            let save: unsafe extern "system" fn(*mut c_void, *const u16, BOOL) -> i32 =
                com_slot(pf, 6);
            assert!(save(pf, lnk_w.as_ptr(), 1) >= 0);
            com_release(pf);
            com_release(sl);
        }

        assert!(update_shortcut_icon(&lnk_path, &ico_path).is_ok());

        // SAFETY: Reloads temporary `.lnk` and reads `GetIconLocation` via COM vtable slot 16.
        unsafe {
            let mut sl: *mut c_void = ptr::null_mut();
            let hr = (com.co_create)(
                &raw const CLSID_SHELL_LINK,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER_VAL,
                &raw const IID_ISHELL_LINK_W,
                &raw mut sl,
            );
            assert!(hr >= 0 && !sl.is_null());
            let mut pf: *mut c_void = ptr::null_mut();
            let qi: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
                com_slot(sl, 0);
            assert!(qi(sl, &raw const IID_IPERSIST_FILE, &raw mut pf) >= 0);
            let load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
                com_slot(pf, 5);
            assert!(load(pf, lnk_w.as_ptr(), 0) >= 0);
            let get_icon: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut i32) -> i32 =
                com_slot(sl, 16);
            let mut icon_buf = [0_u16; 260];
            let mut icon_idx = -1_i32;
            let len_i32 = i32::try_from(icon_buf.len()).unwrap_or(260);
            assert!(get_icon(sl, icon_buf.as_mut_ptr(), len_i32, &raw mut icon_idx) >= 0);
            let end = icon_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(icon_buf.len());
            let got = String::from_utf16_lossy(&icon_buf[..end]);
            assert_eq!(
                got.to_ascii_lowercase(),
                ico_path.to_string_lossy().to_ascii_lowercase()
            );
            assert_eq!(icon_idx, 0);
            com_release(pf);
            com_release(sl);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
