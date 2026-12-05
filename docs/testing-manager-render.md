# Manager Window Render Diagnostic Flags

Temporary CLI flags for testing Window transparency / partial-repaint behavior in `applock-manager.exe` on real Windows hardware. These flags are **not persisted** to config and will inform which single behavior becomes the default in the follow-up PR.

## Usage

```powershell
applock-manager.exe --render-mode=default
applock-manager.exe --render-mode=opaque
applock-manager.exe --render-mode=gdi-fallback
```

Space-separated form (`--render-mode opaque`) is also accepted. Unknown values fall back to `default`.

## Modes

- `default`: Baseline Win32 guard (`WS_EX_LAYERED` / `WS_EX_TRANSPARENT` cleared, `WM_ERASEBKGND` returns `1`, async Slint redraw on focus/restore/display/theme events).
- `opaque`: Clears `WS_EX_NOREDIRECTIONBITMAP`, disables Windows 11 DWM backdrop attributes (`DWMWA_USE_HOSTBACKDROPBRUSH`, `DWMWA_SYSTEMBACKDROP_TYPE`), paints a solid theme-matched GDI brush on `WM_ERASEBKGND`, and triggers async redraws on `WM_DPICHANGED`, `WM_DWMCOMPOSITIONCHANGED`, `WM_POWERBROADCAST` resume, `WM_WTSSESSION_CHANGE`, and `WM_SHOWWINDOW`.
- `gdi-fallback`: Includes everything in `opaque`, plus triggers async Slint redraw on OS `WM_PAINT` (coalesced) and blits a full `window.take_snapshot()` frame via Win32 `SetDIBitsToDevice` with alpha forced to `0xFF`.
