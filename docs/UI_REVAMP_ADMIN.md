# UI revamp: the application shell and the administration, account and help pages

The third pass of the UI work (after `docs/UI_KIT.md` / `docs/SOC_HUNT_UI.md` and `docs/UI_REVAMP.md`). It rebuilds the **application shell** (navigation, notifications, account menu, phone layout, first-run checklist) and the **administration, account and help pages**. Route paths, nav entries, API calls and every sign-in, session and RBAC behaviour are unchanged; the one new server route is the read-only `GET /api/onboarding`.

Dark navy, Chakra Petch, vanilla JavaScript and CSS, same-origin only (the CSP stays valid), no new runtime dependency. Every page keeps `title` and `render(container)` and cleans up on a route change.

## The shell

| Part | Files | What it does |
|---|---|---|
| Collapsible rail with tooltips | `sidebarToggle.js` (existing), `shell.js`, `shell.css` | The icon rail is still the default. Every icon's tooltip now reads "Label: what it does", so the rail is usable without expanding it. `[` toggles it. |
| Module switcher with accents | `shell.js`, `shellLogic.js` (`MODULE_ACCENTS`) | One module is shown at a time (unchanged). Each module has an accent colour used for the sidebar stripe, the picker and "Switch module" rows, and the breadcrumb dot; the module number and name are always shown too, so colour is never the only signal. |
| Pinned favourites | `shell.js`, `shellLogic.js` | A star beside every page (up to 8, kept in this browser, `quanta.favs`) puts it in a "Pinned" group at the top. Pins for pages that no longer exist (licence, feature flag) are dropped on read. |
| Breadcrumbs | `shell.js`, `shellLogic.js` (`buildCrumbs`) | Module (linked to its overview) then page, above the title. Hidden on phones, Home and the sign-in pages. |
| Notification centre | `notifications.js`, `shellLogic.js` | All / Unread / Critical tabs with counts, events grouped by category (collapsible, unread first, worst severity first), mark one or all read. Read state is still per browser. |
| Account menu | `auth.js`, `prefs.js` | Profile, Inbox, Notification settings (administrators), **Theme** (auto, dark, light) and **Density** (comfortable, compact) toggles, the shortcut sheet and Log out. Escape closes it and returns focus. |
| Compact density | `shell.css`, `prefs.js` | `data-density="compact"` on the root tightens content padding, table rows, cards, buttons and the sidebar. Also on `d`, the palette ("Toggle compact density") and the profile page. |
| Keyboard shortcuts | `shell.js`, `shellLogic.js` | The existing `?` sheet now also lists `[`, `g i` (inbox), `g p` (profile), `g s` (support), `d` (density), `t` (theme). Ctrl/Cmd+K palette gains account actions. |
| First-run checklist | `remediation/onboarding.py`, `dashboard/onboarding_api.py`, `shell.js`, `pages/overview.js` | A card on Home. **Every line is read from this deployment** (connections stored, findings in the queue, assets with an owner, teams, a stable session secret set, SSO configured, a backup file found) and links to the page that finishes it. Administrators see all steps, other people only theirs. Hide and "show again" are per person per browser. Never returns a secret, only whether one is set; an unreadable fact counts as not done. Licensed as core. |
| Phone navigation | `shell.js`, `shell.css` | Below 721 px the icon rail is not used (it ate about 64 px of a 375 px screen). A slide-over drawer holds the same one-module-at-a-time menu with full labels and pins; a bottom bar offers Home, Menu, Search (opens the palette), Inbox (with an unread dot) and You. Escape, the scrim and any navigation close the drawer and focus returns to the button. The threat-intel banner is clamped to three lines on phones. |
| Hiding admin-only pages | `shell.js` | A sidebar page whose tip begins "Admin" (the convention the palette already used) is not listed for non-administrators. A convenience only: the page would show a refusal and the server enforces access. |

## The pages

| Page | Route | What changed |
|---|---|---|
| Admin Settings | `/admin` | Settings grouped (AI model and limits, usage and spend, system health, environment, connectors, people) with a search by name, keyword or environment variable; per-user overrides; changes are reviewed in a diff before saving. Environment settings never carry a value. |
| People | `/admin/people` | KPI tiles, directory with role and team facets, search, sortable table with column chooser and CSV, row drawer, bulk set team, change role, clear team (each previewed then confirmed; the last administrator and yourself are protected), invite dialog with a strength meter, a generator and an **effective-access preview** (what the role and team can and cannot do), Teams and Auto-routing tabs. |
| Access Governance | `/access-governance` | Overview with severity facets, **review boards** (Pending, Certified, To revoke, reviewer workload), certify, revoke and reassign (certify was exercised; revoke and reassign were not clicked), the SoD / privilege **pre-check**, import and roster. |
| Support | `/support` | A service-desk inbox: queue list (breached first, then least time left) beside the ticket, SLA clocks, a "why it was routed here" explanation, internal notes, triage, CSAT stars, SLA escalations preview, Analytics and Policy tabs with the priority matrix. Ticket in the URL (`?ticket=`). |
| FAQ | `/faq` | Searchable (every word must match, questions rank above answers), categorised with counts, deep-linkable (`?q=`, a stable anchor per question), expand/collapse all. **The FAQ array is unchanged** and stays in sync with `docs/FAQ.md`. |
| Profile | `/profile` | Who you are, what your role allows and does not, theme and density, shortcut sheet, show the checklist again, change password. |
| Notification settings | `/notification-settings` | An event by channel matrix; toggling edits only that subscription block in the YAML, with a line diff before saving. |
| Inbox | `/inbox` | Filters, search, grouping, read and unread, per-browser read state (unchanged). |
| Sign-in and signed-out | `/login`, `/logout` | Split layout on `authHero.js`; the SSO button logic and every auth call are untouched. |

## Bugs found and fixed while verifying

* `/capabilities?area=admin` left the sidebar on the module picker: Administration has no "Module overview" item, so no module matched. `nav.js` `findModule` now opens the module named by `area` (an additive three-line change).
* The People table's Person column was squeezed to about 40 px when the facet column and an expanded sidebar shared the width (the fixed-width metric columns left it the remainder). The table now has a minimum width and scrolls inside its wrapper.
* The Support KPI row wrapped one tile onto a second line at 1280 px; tiles may now be narrower.
* The topbar title was truncated (`Security Posture Ov...`) beside a wide search box; the title keeps its natural width up to 45 % and the search yields.
* The access-governance pre-check printed the raw verdict code ("no-issue-found") in its heading.
* On phones the AI-trend button floated over the open drawer, the dev-environment banner covered the drawer's brand row, and the threat-intel banner filled the first screen.

## Verified and not verified

Verified live in a browser pane against a throwaway server (SQLite in a temp file, a throwaway session secret, dev environment, two teams, an administrator, a team-scoped user and two more accounts, three support tickets, five access entitlements with a roster and one review):

* **1280 px, as administrator**: rail and expanded sidebar, module accent stripe, pin and unpin, breadcrumbs, command palette, notification centre, account menu with theme and density toggles (compact applied and persisted; light theme applied), shortcut sheet, onboarding checklist on Home with real values, People (invite with validation, generated password, create; select, change-role dialog opens), Support (open a ticket and read its clocks), Access Governance (open a review board and certify; pre-check; every tab loads), FAQ search and deep link, sign-in and signed-out pages.
* **375 px**: no sideways page scroll on any rebuilt page, the bottom bar, the drawer (opens, lists the module and pins, closes on navigation), the checklist and the access pages.
* **As a non-administrator on a team**: the admin pages show the refusal, the sidebar hides the "Admin" pages, the checklist shows only the person's steps, Support, Profile, Inbox, Notification settings and FAQ load.
* Console watched throughout: no uncaught errors; the only error is the `401` before sign-in.

Not verified: 800 px was only checked by the layout rules (the shell's breakpoint is 720 px), Safari and Firefox, a screen reader, drag and drop (the review boards use buttons), a real identity provider behind the SSO button, a real SMTP server behind notification settings, many replicas behind the live stream.

## Limits

* **No disable switch for accounts.** The brief asked for invite/disable with confirmation. Quanta has no server-side "disabled" state (a session is a signed cookie and sign-in checks the password), and adding one changes sign-in and session behaviour, so it was not done here. The People page says so; to limit someone, remove the administrator role and give them a team; to remove an account use the database tooling.
* Pins, density, theme, the dismissed checklist and read notifications are **per browser**, not per account.
* The checklist's "backup found" looks for `quanta-backup-*.zip` in `QUANTA_BACKUP_DIR` or the repository's `backups/`; a backup kept elsewhere reads as not done.
* Hiding admin pages from the sidebar is cosmetic.
* The Support, People and Access Governance pages need an administrator for most actions; a non-administrator sees only what they own.

## Screenshots

`docs/images/modules/admin-people.webp`, `help-support.webp`, `grc-access.webp` and `home-dashboard.webp` were replaced with views of the rebuilt pages; `shell-phone-drawer.webp` shows the phone drawer at 375 px.

![People](images/modules/admin-people.webp)
![Phone drawer](images/modules/shell-phone-drawer.webp)

## Tests

`tests/test_admin_ui_js.py` (Node; skipped without it) covers the pure logic (people facets, filters, effective access, bulk plan guards, invite validation, password strength; settings search and diff; notification matrix parse, toggle and diff; support priority, inbox order, routing text; board columns and reviewer load; FAQ slugs and search; breadcrumbs, favourites, notification filtering, checklist summary, preferences; the sign-in redirect rule; module focus for an overview) plus static checks on every rebuilt page (keeps `title`/`render`, registers cleanup, no blocking dialogs). `tests/test_onboarding.py` covers the checklist builder and route (login required, admin versus user steps, no secret value in the response). The DOM behaviour is checked in a browser as described above.
