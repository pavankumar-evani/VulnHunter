# UI revamp: the connector pages

The connector pages used to be fourteen separate pages that each had a form, a Test button and a Fetch button. They are now one experience built from one small kit, so a person who has used one connector knows how to use all of them. Dark navy, Chakra Petch, vanilla JavaScript and CSS, same-origin only (the CSP stays valid), no new runtime dependency. Every route, nav entry and existing API call is unchanged.

![The connector gallery](images/modules/conn-gallery.webp)

## What was rebuilt

| Page | Route | Shape |
|---|---|---|
| Tenable.io, Qualys VMDR, Prisma Cloud, Cortex XSIAM, Infoblox, Axonius, Active Directory | `/tenable` `/qualys` `/prismacloud` `/cortex-xsiam` `/infoblox` `/axonius` `/active-directory` | **Pull**: test, preview, confirm-gated fetch |
| OpenVAS / Greenbone | `/openvas` | **Scan engine**: connect, launch a scan (always confirmed), track it, import the results |
| Jira Cloud, ServiceNow, Splunk HEC | `/jira` `/servicenow` `/splunk` | **Push**: a rule editor, a dry run, a confirm-gated send, linked tickets |
| CMDB import | `/cmdb-connector` | **File import**: upload a CSV, check the column matching, preview, confirm to apply |
| CrowdStrike Falcon | `/xdr` | **Reference**: a guided page with the read-only scope and a Python snippet (there is no form for it) |
| Connector gallery | `/adaptors` | Search, filter and status cards for every connector, plus an add-connection flow |

What every page has, in the same place:

* **A header with health.** A health chip (Healthy, Failing, Not syncing, Never run, Syncing, Disabled, or "Simulated"), the age of the last sync, and a link to the gallery.
* **The honest verification badge, always visible.** "Never run against a live account", with the one-sentence statement beside it. It cannot be dismissed.
* **A stored-connection panel** (administrators): the last result as tiles (fetched, new, updated), the sync cadence (manual, 15 minutes, hourly, 6 hours, daily, weekly) and the enabled switch, which are saved to the stored connection, the next run, and **Sync now** with a progress poll. Without a stored connection the panel says so and points to Connections.
* **A guided connect stepper.** What you need, where to find it, exactly what to grant (read-only for pull connectors; least privilege, stated as a write, for push connectors), then Test, then Preview and run. It can be hidden and remembers that (one non-sensitive key).
* **Test, Preview, Fetch.** Keyboard shortcuts T, P and F. A **preview** is a real dry run to the server and says exactly what will be requested, what file or store will be written, and what will not happen. **Fetch** opens a confirm dialog that repeats the plan and needs a tick before it is enabled; the server is called with `confirm` only after that.
* **A clear pass or fail.** A failed test shows the vendor's own message and a **How to fix it** list matched to the error (a rejected credential, a forbidden role, a timeout, a name that does not resolve, a certificate, a refusal, an address Quanta will not contact, a missing GVM library, and vendor-specific ones). An unknown error still gets a next step.
* **A live run log** (copy, clear). Secrets typed into the form are masked out of it.
* **A results summary** with drill-down tables (filter, export CSV).

Push pages add the **rule** (severity floor, minimum EPSS, KEV only, most per run) with a live count of how many findings match, how many were already pushed and what the next run would send, a table of the next ones in line, **Save rule** to the stored connection, **Dry run** (builds every payload, shows each one as JSON, sends nothing) and **Send** (a confirm dialog stating how many tickets or events and where). A linked-ticket table follows the findings that were sent and their external state.

The gallery lists all 42 catalogue entries as cards or a list: status (Connected, Failing, Stored but not running, Ready to connect, Reference only), type, category and vendor facets, search (press `/`), state kept in the URL, "Facts" for a reference entry, and **Add connection**, which opens a dialog with what to have ready, what to grant and the verification note, then offers the guided page (to test without saving anything) or Connections (to store the credentials).

## The shared pieces

| File | What it is |
|---|---|
| `dashboard/static/js/connectorSpecs.js` | Each connector as plain data: the form fields, what to have ready, where to find it, what to grant, what a fetch reads and writes, and its error fixes. |
| `dashboard/static/js/connectorLogic.js` | Pure logic: error explanation, form checks, the dry-run plan text, sync tiles, the rule model, gallery filtering and URL state, vendor guessing. No DOM, tested under Node. |
| `dashboard/static/js/connectorKit.js` | The shared pieces: page shell, guide, credential form, run log, stored panel, plan card, confirm dialog, mini tables. |
| `dashboard/static/js/connectorFlows.js` | The page shapes: `renderPull`, `renderPush`, `renderScan`, `renderReference`. |
| `dashboard/static/connectors.css` | Styles (`cx-` prefix), reusing `sx-`, `ui-` and the theme variables. |
| `tests/test_connectors_ui_js.py`, `tests/test_connector_endpoints.py` | The tests. |

Two read-only API routes were added for the push pages (both administrator only and licensed with the connections prefix): `GET /api/connections/ticket-links?system=` and `GET /api/connections/push-preview`.

## Secrets

Nothing sensitive is kept in the browser. Credentials live only in the form fields, are sent in the body of one request, are cleared on leaving the page (and by **Clear credentials**), are masked out of the run log, and never appear in a URL, `localStorage` or `sessionStorage`. The only keys the pages write are `quanta.connectors.guide` and `quanta.connectors.view` (whether the guide is open, cards or list). A test fails if anything else is added.

## Honest limits

* **No connector has run against a live account.** Each is built against the vendor's public API and unit-tested against hand-written fakes, and every page says so in a badge that cannot be hidden. The Test and Fetch flows here were exercised only against vendors' real hosts with obviously false credentials (to see the failure explanations) and against the simulated connectors.
* **Schedule controls only where the backend has them:** the stored connection's cadence and enabled switch. A one-off page run (typed credentials) is never scheduled, and says so.
* **A dry run on a push page covers every current finding**, not only the rule's selection (that is how the existing routes work); the rule governs the scheduled push of a stored connection. The page says this next to the buttons.
* **The CrowdStrike page is a reference page.** There is still no server route that fetches from it.
* **The GVM client library is not in the default install**, so an OpenVAS test on a machine without it reports that, with the fix.
* **Rule preview needs a stored connection to save**; without one the page can still preview what a rule would match.

## How it was verified

Against a throwaway server (sqlite in a temp file, a throwaway session secret, `QUANTA_ENV=dev`, simulated connectors loaded with `seed-demo`), signed in as a throwaway administrator, with the console watched:

* Every one of the fourteen pages was loaded and driven. Tenable: preview with no credentials (the server's dry-run answer), a test with false credentials (the 401 explained with the Tenable-specific fix), fetch confirm dialog (cannot proceed without the tick, then the vendor's refusal explained), cadence change saved, **Sync now** queued and polled to its result. Qualys, Prisma Cloud, Cortex XSIAM, Infoblox, Axonius, Active Directory: preview plan and form fields. OpenVAS: test (missing library explained), the scan-launch confirm dialog (refuses an empty target list; ticks required). Jira: rule edit with live match counts (9,542 findings: 5,212 match High, 47 with Critical, KEV and EPSS 0.9), saved to a stored connection and read back, dry run of 9,542 payloads (paged), send confirm dialog with the count. ServiceNow and Splunk: dry run and a payload JSON dialog. CMDB: a CSV was uploaded, matched (2 existing, 1 stored), and the apply dialog shown (cancelled). Gallery: search, status filter chips, URL state, Add connection dialog.
* Narrow widths: the browser pane's own mobile and tablet emulation hung in this environment (the renderer stopped answering), so 375 px was checked by loading every page at the pane's width, applying the connector stylesheet's three narrow-width rules (960, 720 and 640 px) and constraining the content column to 343 px: nothing overflows its column on any page; the long tables scroll inside their own region. This is a measurement of the layout rules, not a run on a phone.
* Slow loads on the 9,500-finding estate come from the live queue recompute described in `docs/UI_REVAMP.md`, not from these pages.

Bugs found and fixed while verifying: "Login required" (an ended session) was explained as "a required field is empty"; a push page's guide said "What to grant (read-only)" for connectors that write; the gallery's vendor facet split "Recorded Future" into "Recorded"; the gallery's Add connection button only linked to Connections without saying what was needed; a missing GVM library was reported as an unknown error.

Tests: `python -m unittest tests.test_connectors_ui_js tests.test_connector_endpoints tests.test_capabilities tests.test_licensing tests.test_ui_kit_js tests.test_modules_ui_js tests.test_soc_hunt_ui_js` (Node is needed for the first and the last four; they are skipped without it).

Not exercised: Safari and Firefox, a screen reader, any real vendor tenant, a stored push connection actually sending (it would call a real service), the scheduled push.

![Tenable header, health and guide](images/modules/conn-tenable-header.webp)
![A dry-run plan](images/modules/conn-tenable-preview.webp)
![A failed test explained](images/modules/conn-openvas-test-failure.webp)
![A push rule with live match counts](images/modules/conn-jira-rule.webp)
![The CMDB import preview](images/modules/conn-cmdb-import.webp)
