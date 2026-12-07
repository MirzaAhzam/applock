# DESIGN.md: AppLock visual and writing direction

The anti-slop rulebook is a **filter**: it removes generic AI-looking UI, text and code, but it does not choose a direction. **This file is the direction.** Agents read it before any UI work and finish with the antislop Delivery Gate report. The owner may edit any value here; agents must not change it on their own.

Status: **owner-approved visual restyle** (Cyberpunk + Claymorphism over the real desktop Slint screens). Values marked **[owner]** reflect the approved palette, shapes, and typography.

---

## 1. Character

**High-contrast Cyberpunk + Claymorphism utility.** AppLock pairs tactile 3D clay surfaces and asymmetric chamfered corners with high-legibility dark/light contrast, while keeping every screen honest, fast, and strictly functional (zero fake stats, zero hype copy, zero unimplemented features).

| It is | It is not |
|---|---|
| Tactile clay surfaces with asymmetric cyber cuts | Default AI purple/blue gradients |
| Honest real-time counts, lists, and logs only | Invented stats, "ARMED" badges, or placeholders |
| Native Windows Slint desktop UI (software-rendered LockUI) | A web view, Electron shell, or mobile layout |
| Crisp English + Urdu (RTL) with matching locale keys | Hardcoded untranslated UI copy or emojis |

One memorable detail: the lock screen displays the real locked app name and icon slot on a tactile clay card with a `4px` glowing top accent bar, a pressed password/PIN field, and a crisp Windows Hello secondary button when enabled. The only motion is a brief (`<= 120 ms`) state transition: pressed depth on click, short field shake on wrong credential, and quick fade-out on unlock (all disabled when `reduced-motion` is on).

## 2. Colors **[owner]**

Defined once as tokens in `ui/tokens.slint`. Components reference `Tokens` instead of raw hex values. Light and dark follow the Windows setting, with a manual toggle (`toggle-theme()`).

| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` | `#ECE8DF` | `#0E0F0C` | Window backdrop |
| `surface` | `#F4F1EA` | `#171914` | Raised clay cards & panels |
| `text` (`ink`) | `#16160F` | `#F1F0E6` | Primary text |
| `text-muted` | `#6B6A5E` | `#8D8C7D` | Secondary text |
| `accent` | `#FF4D2E` | `#D7FF3A` | Primary actions, active indices, toggles on |
| `accent2` | `#B6F000` | `#FF4D2E` | Secondary cyber highlight / error contrast |
| `clay-highlight` | `#FFFFFF` | `#24271D` | Subtle raised clay top-left rim |
| `clay-shadow` | `#CFC9BA` | `#050604` | Raised clay drop-shadow & pressed inset tone |
| `on-accent` | `#16160F` | `#0E0F0C` | High-contrast ink on accent buttons (meets WCAG AA in both modes) |
| Terminal (always dark) | `#0B0F0A` bg, `#122014` header, `#39FF6A` text, `#FFD23A` warn, `#FF4D5E` error, `#6AA57A` timestamp, `#39FF6A55` border | same | Activity / Logs terminal view |

Rules:
- Dual-accent palette (`accent` + `accent2`) without purple/blue gradients.
- Tactile depth uses Slint `drop-shadow-*`, highlight borders, and recessed fills — **no runtime `backdrop-filter` blur**.
- Every text/background pair meets WCAG AA (`4.5:1` body, `3:1` bold UI controls). Never convey state by color alone.

## 3. Typography

| Role | Font | Size / weight |
|---|---|---|
| UI (English) | **Chakra Petch** (fallback: **Segoe UI Variable**) | 14 px body, 12 px caption, 20 px title, 28 px lock title |
| UI (Urdu) | **Nirmala UI** (installed with Windows) | Sizes 2 px larger; line height 1.6 |
| Logs / indices / monospace | **JetBrains Mono** (fallback: **Consolas**) | 13 px log lines, 12 px tab indices |

- **No bundled font files.** Fonts are referenced by family name with Windows system fallbacks so installer size (`<= 10 MB`) and LockUI cold start (`<= 150 ms`) budgets remain intact.
- Icons: built-in Slint `Path` vector shapes only. No emoji icons.

## 4. Layout and spacing

- Generous `20 px` (`space-gap`) spacing between Manager panels and controls; `4 px` / `8 px` / `16 px` / `20 px` / `24 px` scale.
- Asymmetric cyber radii (per-corner `border-*-radius`): cards `32 px`, buttons `22/22/22/6 px`, nav items `20/20/20/6 px`, floating sidebar `40/40/40/12 px`, lock popup card `44/44/44/12 px`, activity terminal `6/32/6/32 px` (mirrored for RTL where appropriate).
- Minimum click target `32 x 32 px` (`44 px` height on lock screen controls).
- Manager window: floating clay sidebar (`~230 px` wide, horizontal bar below `820 px` width) with existing 6 tabs (`Apps`, `Folders`, `Hidden`, `Security`, `Activity`, `Honest limits`) indexed `01`–`06` and sidebar-bottom theme toggle (`toggle-theme()`).
- Windows respect DPI (100% to 300%), multi-monitor, and RTL mirroring for Urdu.

## 5. Screens

### 5.1 Lock screen (most important)
- Fixed-size (`420 x 372` logical px, non-resizable), centered in the target app's monitor work area, topmost window. Follows the active Light or Dark cyberpunk-clay palette (`44/44/44/12` card radius, `4 px` accent top strip, pressed password/PIN field, clay buttons).
- Top to bottom:
  1. Top-right (top-left in RTL) circular **X** clay button: accessible name and tooltip `"Cancel and close app"`. Clicking X or pressing `Esc` closes the lock popup and terminates the locked app; it never unlocks.
  2. Top-center shield + lock emblem (`Path` vector icon with subtle accent ring).
  3. Brand title (`"AppLock"`, localized and mirrored in RTL).
  4. 32 px app icon placeholder + subtitle `"Enter your password to unlock <App name>"` (ellipsized if long, fixed height so layout never shifts).
  5. Pressed-style Password/PIN input field (`44 px` height, leading lock icon, trailing eye show/hide button, `accent2`/error highlight + `<= 120 ms` shake on wrong attempt). Accepts both PIN and password, and stays enabled while Windows Hello is prompting.
  6. Action row (`44 px` height): primary asymmetric clay `"Unlock"` button (`accent` fill + glow), or when Windows Hello is enabled, available, and enrolled, `"Unlock"` beside secondary clay `"Use Windows Hello"` button (mirrored in RTL).
  7. Fixed-height bottom status slot (2 lines max, no layout shift).
- Focus starts in the field; `Enter` submits; `Esc` cancels; Tab order is field -> eye -> Unlock -> Use Windows Hello (if shown) -> X.

### 5.2 First-run wizard
Four steps, one decision per screen: 1) Create PIN or password, 2) Add recovery (Google/Microsoft email), 3) Save recovery codes (copy, print, or save), 4) Choose apps to lock. Show "Step 2 of 4", nothing else decorative. Each step can be revisited from Security settings.

### 5.3 Manager
- Apps: search field, list rows with icon, name, lock toggle, a mode summary ("Ask every time", "Grace 5 min"). Empty state: "No apps locked yet. Choose an app from the list."
- Security: change PIN/password, Windows Hello, recovery, intruder photo (with the plain sentence "Takes a photo with your camera after 3 wrong attempts. Saved only on this PC.").
- Activity: a simple table (time, event, app, result) with filter and "Clear log".
- Honest limits page under Security: a short, plain list of what AppLock cannot protect against.

## 6. Components (the full set; add nothing without need)

Button (primary, secondary, danger), text field, PIN pad, toggle, list row, dropdown, dialog, inline message (info, warning, error), navigation item, tooltip.

Every component defines all states: default, hover, focus (2 px `accent` ring with 2 px offset), pressed, disabled, error, loading, and empty where it applies.

## 7. Motion

- Only for state changes. Maximum 120 ms, ease-out. Nothing loops, bounces, or pulses.
- Everything is static when the system "reduce motion" setting is on.
- No loading spinners longer than needed; show text ("Checking...") for anything over 300 ms.

## 8. Writing and tone

Follows `antislop-copywriting`.

- Plain, short, factual sentences. Say what happened and what the user can do.
- No exclamation marks, no hype ("powerful", "seamless", "next-gen"), no emoji, no "Oops!".
- Errors: say what went wrong and the next step. "The PIN is wrong." not "Authentication failed due to invalid credentials."
- Buttons use verbs for the action: "Unlock", "Lock app", "Save recovery codes", "Cancel and close app".
- **Never invent numbers or claims.** No "military-grade", no "100% secure", no counts that the app did not measure.
- Quick Lock is always described as: "Hides the item and blocks normal access. It does not encrypt it."
- Every string exists in English and Urdu. Urdu is written by a natural-language translation, not word-by-word, and reviewed by a native speaker before release.

## 9. What antislop must catch in this project (checklist for the Delivery Gate)

- "beta" or "NEW" pills, default purple/blue AI gradients
- Fake stats ("10,000 apps protected", "12 apps protected"), fake security badges, fake testimonials
- Stock illustrations, mascots, emoji bullets or emoji icons
- Hype or vague copy, lorem ipsum, "Welcome to the future of..."
- Low-contrast text, missing focus ring, color-only state
- Comments that only restate the code
- Hard-coded colors or sizes outside `tokens.slint` (except documented `repaint-bg` flip shades and always-dark terminal palette tokens)

## 10. Change control

- Owner approved this Cyberpunk + Claymorphism visual direction in session 2026-12-08 (`ui/tokens.slint`, `ui/manager/manager.slint`, `ui/lockui/lock.slint`, `DESIGN.md`).
- Further changes to tokens or screens require a `feat(ui)` or `chore(design)` PR keeping `DESIGN.md` and `ui/tokens.slint` in sync.
