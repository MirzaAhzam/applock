# DESIGN.md: AppLock visual and writing direction

The anti-slop rulebook is a **filter**: it removes generic AI-looking UI, text and code, but it does not choose a direction. **This file is the direction.** Agents read it before any UI work and finish with the antislop Delivery Gate report. The owner may edit any value here; agents must not change it on their own.

Status: proposed direction, awaiting owner approval. Values marked **[owner]** are the most likely to be changed.

---

## 1. Character

**A quiet, exact, trustworthy tool.** AppLock guards something personal, so the interface should feel like a well-made lock: plain, solid, and calm. It says what it does and gets out of the way.

| It is | It is not |
|---|---|
| Plain, precise, steady | Flashy, "futuristic", gamified |
| Native-feeling on Windows 10 and 11 | A web page in a window |
| Fast to read in a second at the lock screen | A dashboard full of cards |
| Honest about limits | Full of security hype and badges |

One memorable detail (the "liveliness" antislop asks for): the lock screen shows the **real icon and name of the app being unlocked**, large and centered, so the user instantly knows what they are unlocking. The only motion is the state change: a short, firm shake of the field on a wrong PIN, and a quick fade-out on success.

## 2. Colors **[owner]**

Defined once as tokens in `ui/tokens.slint`. Components never use raw hex values. Light and dark follow the Windows setting, with a manual override.

| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` | `#F6F5F2` | `#121413` | Window background |
| `surface` | `#FFFFFF` | `#1B1D1C` | Panels, fields |
| `text` | `#16181D` | `#ECEBE6` | Main text |
| `text-muted` | `#5A5F6B` | `#A3A8A2` | Secondary text |
| `border` | `#D9D6CF` | `#2E3230` | Lines, field outlines |
| `accent` | `#0B6B5D` | `#4FD1B5` | Primary button, focus ring, toggles on |
| `on-accent` | `#FFFFFF` | `#0A1A16` | Text on accent |
| `danger` | `#B3261E` | `#F2837B` | Errors, wrong attempt, destructive actions |
| `warning` | `#8A5A00` | `#E5B04A` | Lockout, limits notices |

Rules:
- One accent color only. Deep teal-green was chosen on purpose: it avoids the default blue-purple gradient look and reads as calm and secure.
- **No gradients, no glow, no glass/blur effects, no drop-shadow stacks** in Manager or general surfaces; separation comes from spacing and 1 px borders. **Owner-approved exception (Lock popup only):** the lock popup (`applock-lockui`) uses a fixed dark navy (`#0F111D`) and orange/amber gradient (`#F9A61A` -> `#ED8B0E`) with subtle static corner streaks and a static concentric ring around the shield-lock emblem (no runtime blur) as the owner's brand choice, regardless of Windows light/dark theme.
- Every text/background pair must meet WCAG AA (4.5:1 body, 3:1 large text and UI parts). Verify with the contrast checker that ships with antislop. Never show state by color alone; add text or an icon.

## 3. Typography

| Role | Font | Size / weight |
|---|---|---|
| UI (English) | **Segoe UI Variable** (Windows 11), fallback Segoe UI | 14 px body, 12 px caption, 20 px title, 28 px lock-screen app name |
| UI (Urdu) | **Urdu Typesetting** / **Nirmala UI** (installed with Windows) | Sizes 2 px larger; line height 1.6 |
| PIN digits | Segoe UI Variable, tabular figures | 24 px, weight 600 |

- **System fonts only.** No font files bundled. This keeps the install small and the first frame fast.
- Weights: 400 and 600. No more than two weights on any screen.
- No all-caps labels, no letter-spaced "eyebrow" text.
- Icons: **Segoe Fluent Icons** (system font) or simple built-in vector shapes. No emoji, no sparkle, no decorative illustrations.

## 4. Layout and spacing

- 4 px base unit. Spacing scale: 4, 8, 12, 16, 24, 32, 48.
- Corner radius: 6 px for fields and buttons, 8 px for dialogs. No pill shapes except toggles.
- Minimum click target 32 x 32 px (40 px on the lock screen PIN pad).
- Left-aligned reading. No centered paragraphs. No decorative dividers.
- Manager window: left navigation list (Apps, Profiles, Security, Activity, Folders), one content area. No nested cards, no icon grids of equal-size tiles.
- Windows respect DPI (100% to 300%), multi-monitor, and RTL mirroring for Urdu (navigation moves to the right, text aligns right, PIN pad stays in normal digit order).

## 5. Screens

### 5.1 Lock screen (most important)
- Fixed-size (`420 x 372` logical px, non-resizable), centered in the target app's monitor work area, topmost window. Uses the owner-approved always-dark navy (`#0F111D`) + orange (`#F9A61A` / `#ED8B0E`) palette (`docs/design/lock-popup-reference.png`) in both Windows light and dark themes.
- Windows 11 uses DWM rounded corners (`DWMWCP_ROUND`); Windows 10 falls back cleanly to straight corners without clipping.
- Top to bottom:
  1. Top-right (top-left in RTL) circular **X** button: accessible name and tooltip `"Cancel and close app"`. Clicking X or pressing `Esc` closes the lock popup and terminates the locked app; it never unlocks.
  2. Top-center shield + lock emblem (orange gradient, static concentric glow ring — no runtime blur).
  3. Brand title `"AppLock"` (`"App"` white, `"Lock"` orange, localized and mirrored in RTL).
  4. 32 px app icon placeholder + subtitle `"Enter your password to unlock <App name>"` (ellipsized if long, fixed height so layout never shifts).
  5. Password/PIN input field (`44 px` height, orange border, leading lock icon, trailing eye show/hide button with accessible state, mirrored in RTL). Accepts both PIN and password (`"PIN or password"`), and stays enabled while Windows Hello is prompting.
  6. Action row (`44 px` height): full-width orange-gradient `"Unlock"` button (`#0D0F18` text + unlock icon), or when Windows Hello is enabled, available, and enrolled for the signed-in user, `"Unlock"` beside secondary dark `"Use Windows Hello"` button (`#0B0B13` surface, `#E07A16` border, `#F5F6F8` text, mirrored in RTL).
  7. Fixed-height bottom status slot (2 lines max, no layout shift): empty when password-only; shows factual Windows Hello guidance (`Available`, `Cancelled`, hardware/policy/timeout states), or `"N attempts left before a 30-second wait"` + 120 ms field shake (skipped under reduced motion), or live lockout countdown `"Too many attempts. Try again in 0:27."`.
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

- Sparkle/AI icons, "beta" or "NEW" pills, gradient or glow backgrounds
- Fake stats ("10,000 apps protected"), fake security badges, fake testimonials
- Equal-size card grids, centered hero text, decorative dividers
- Stock illustrations, mascots, emoji bullets
- Hype or vague copy, lorem ipsum, "Welcome to the future of..."
- Low-contrast gray text, missing focus ring, color-only state
- Comments that only restate the code
- Hard-coded colors or sizes outside `tokens.slint`

## 10. Change control

- Only the owner approves changes to this file. Agents may propose changes with a short reason and a before/after description.
- A change to tokens in this file is a `feat(ui)` or `chore(design)` PR that updates `ui/tokens.slint` in the same commit.
