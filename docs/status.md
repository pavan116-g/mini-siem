# MiniSIEM ticket console: progress

Rebuilding the SOC console as a minimal, ticket-based UI. Work happens in
steps; nothing is committed until asked.

## Step 1: Tickets backend (done, waiting on migration approval)

**Storage:** OpenSearch index `minisiem-tickets` (template
`opensearch/index-templates/tickets.json`) plus `minisiem-tickets-meta`
holding the `TKT-` counter (incremented with optimistic locking).

**Detector (`detector/tickets.py`, hooked in `detector/main.py`):**
- every candidate the engine writes as an alert also calls
  `create_or_update_ticket()`; the engine, rules and `alerts` index are unchanged
- grouping: one open ticket per (rule, main risk object: IP, else user, else host);
  new activity is appended (`+N events`)
- a closed ticket is never reopened by the same window being re-evaluated;
  only newer activity opens a new ticket
- event count + evidence (first 3, last 1, "N more") are recomputed from
  `logs-*` with the rule's own filter, so re-runs are idempotent
- summary sentence per rule, risk objects (ip, device, up to 3 users, urls,
  process), risk score = severity base + IP-in-other-open-tickets bonus
  (5 each, max 25) + privileged account bonus (15), with a reason string
- each rule YAML got a human-readable `logic:` line (copied onto tickets)

**API (`dashboard/app/tickets.py`, routes in `dashboard/app/main.py`):**
`GET /api/tickets?status=open|closed|all&q=&risk=&technique=`,
`GET /api/tickets/{id}` (+ related tickets for the attack path),
`POST /api/tickets/{id}/ack|status|notes|close`,
`GET /api/risk-objects/{value}/tickets`, `GET /api/stats?range=24h|7d|30d`,
`GET /api/attack?range=7d|30d|all`, `GET /api/live` (Server-Sent Events, every 2 s).

**Permissions:** detector may create/update tickets; the dashboard may read/update;
analysts may read (`opensearch/security/roles.yml`).

**Tested:**
- throwaway-index test on real lab events: create, same window again (unchanged),
  extend (+9 events), closed + same window (not reopened), closed + later
  activity (new ticket), sequential IDs: all pass
- every endpoint: list/search/404/validation/401 signed-out, SSE stream
  delivers new log lines within ~2 s

**Found and fixed:** log lines written while the host clock ran ~3 h fast are
stored with future timestamps; the live feed now ignores events dated more than
1 minute in the future.

**Migration (`scripts/migrate-alerts-to-tickets.py`): applied 2026-12-24.**
42 alerts -> 30 closed tickets (TKT-0001..0030), all resolution `benign`
(19 "migrated from a closed alert", 11 "auto-closed: stale test data"), 0 open.
12 alerts were repeat detections by the same rule for the same main risk object
and were folded into an earlier ticket, per the grouping rule. Risk scores were
recomputed afterwards (19 changed) so reasons reflect the final state. Old closed
alerts had no recorded close time, so their tickets show the migration time as
`closed_at`. The script refuses to run twice. Next new ticket: TKT-0031.

## Step 2: Design system + layout shell (done)

- `dashboard/static/css/app.css`: palette tokens (bg #0E0F12 ... accent #4C8DFF,
  severity colours only as dots), Inter + JetBrains Mono self-hosted in
  `static/fonts/` (OFL licences alongside), 12 px radius cards, visible focus
  rings, reduced-motion + hidden-tab pausing of all CSS animation
- `index.html` + ES modules in `static/js/`: `main.js` (hash router, top nav,
  avatar menu with sign-out), `live.js` (one shared SSE connection to /api/live),
  `palette.js` (Ctrl K), `api.js`, `util.js` (IST times, ages, escaping)
- top nav: logo + Dashboard / Tickets [open badge] / ATT&CK, 2 px accent underline,
  "Jump to anything · Ctrl K", "Pipeline OK · N/min" (amber "Pipeline lagging"
  after 2 min without events), avatar "A"
- login page restyled in the same system
- old `app.js` / `styles.css` removed (git rm); `/static` served with
  `Cache-Control: no-cache` so module changes always load
- page bodies are placeholders until steps 3-6

**Tested (headless Chrome):** sign-in, shell, live pipeline text, badge, avatar
menu, no console errors; palette logic: Ctrl K opens with focus in the input,
search, arrow selection, Enter opens the ticket route, Esc closes. Real
keystrokes could not be injected in headless mode (test-tool limit), so the
keyboard path was exercised with in-page keyboard events; worth one manual try.

## Steps 3-6: Tickets, ticket detail, ATT&CK, dashboard (built)

- Tickets (`js/pages/tickets.js`): severity strip, Open/Closed/All tabs, search,
  filter chips (risk object, technique), J/K/Enter/A and `/` keys, Acknowledge
  buttons, pulsing "New" dot, global new-ticket toasts + nav badge (`js/main.js`)
- Ticket detail (`js/pages/ticket.js`): risk ring, New/In progress/Closed control,
  close dialog (resolution required), summary, signature, SVG attack path with
  marching dashes, expandable evidence (`GET /api/tickets/{id}/evidence`),
  risk-object cards, assignee, activity + notes (Ctrl+Enter)
- ATT&CK (`js/pages/attack.js`): coverage ring, 15 tactics, tinted chips linking to
  filtered tickets; R010 no longer mapped to T1595, listed under "Indicator matches"
- Dashboard (`js/pages/dashboard.js`, `js/livepanel.js`, `js/charts.js`): KPI cards
  with sparklines, live lab map (SMIL packets), scrolling events/sec chart (canvas +
  requestAnimationFrame), event stream with pause, customizable widget grid
  (pie/bar/table, add/remove, drag reorder, saved in localStorage), IST heatmap

**Tested:** every page renders against real data in headless Chrome with no console
errors. Known artefacts of the migration (Nov alerts closed today): "Median time to
acknowledge 48d" and "Open -30 vs last week" in the KPIs.

## Step 7: end-to-end lab test (not run by Claude)

The lab VM is running and its logs reach the SIEM. The attack itself was not run;
run it yourself and check: one grouped ticket + toast + badge, red packets on the
live map, acknowledge -> note -> close as True positive, ticket moves to Closed.

## Dashboard: match the mockup (spacing, sizes, data bugs)

Front end (`css/app.css`, `js/livepanel.js`, `js/charts.js`, `js/live.js`,
`js/pages/dashboard.js`, `js/pages/tickets.js`, `js/main.js`, `index.html` v=6):
- Content in a centred 1200px container (`main`, padding 36px 40px), dashboard
  sections in a flex column with 24px gaps. Top bar 60px, padding 0 40px, one row
  (nowrap), tabs 24px apart, 2px accent underline on the active tab.
- Focus ring only on `:focus-visible` (`:focus:not(:focus-visible)` has no outline),
  so clicking a tab no longer leaves a blue box.
- KPI cards: label on top, then value (28px/700), delta (12px, coloured) and a
  70x26 sparkline on one bottom-aligned row. Sparklines are 7 daily points
  (`stats.spark`), monotone-smoothed, 2px round-capped stroke. A KPI with no data
  hides its sparkline. Cards measure 83px: 32px padding + 2px border + 15px label
  + 6px gap + 28px value. Getting to 72px would mean shrinking the label or value.
- Live cards: no header divider; LIVE/IDLE tag with a 7px blinking dot (IDLE is
  grey, no blink); 150px map (viewBox 640x150) with 40px rounded node boxes; with no
  attacker the chain starts at lab-vm on the left; 92px events/s strip with a 1px top
  border, soft fill, "events / s · last 60 s" label, flat line + "quiet" at zero;
  no axis labels or grid. Both cards are 318px tall (the stream list is out of flow,
  so the map card sets the height and the list fills ~252px).
- Stream rows: grid 70px / 56px / 1fr, mono faint time, lowercase muted source
  (rule hits show the rule ID in severity colour), one-line messages with ellipsis,
  top/bottom fade mask, small "Pause" chip.
- The live feed keeps the last 50 events and ~70s of events/s samples
  (`js/live.js`), so the stream and chart are full when you come back to the
  dashboard. Before, only the first snapshot had the latest 25 events and it was
  usually used up before the page mounted, leaving the stream with one row.
- Widgets: padding 16px 18px, gap 12px, 14px/600 titles, pie/bar/table as one
  segmented control (30x28 buttons, selected #2A2E37), 170px chart area; bar
  lists capped at 6 rows.

Backend (`dashboard/app/tickets.py`):
- Tickets imported by the migration (activity `who: "migration"`) are left out of
  time-to-acknowledge (only human acknowledgements count) and out of the open /
  unacknowledged history (they were already-closed alerts). The KPI shows "—" with
  "nothing acknowledged in 7d" when there is nothing to count. The Closed list
  shows "—" for their time to close. This also removes "Open −30 vs last week".
- Pipeline status uses the newest `@timestamp` in `logs-*` from any source: amber
  "Pipeline lagging" after 5 min, red "Pipeline down" after 15 min, tooltip
  "last event 2m ago".
- events/min: the rate count and the stream both read `logs-*` on `@timestamp`;
  the rate count now also has the stream's "not in the future" bound. The "0
  events/min" next to cron lines was correct: those lines were 4+ minutes old, since
  lab-vm cron only logs every ~8-10 min.

**Checked** in headless Chrome at 1280, 1440 and 1920px. Content is centred at
1200px, nothing wraps, the live cards are the same height, there are no console
errors, and reduced motion stops the blink and the packets. Still from the
migration: "Closed · 7d: 30, +30 vs last week" (the import closed 30 tickets today).

## Cloud stage: Azure (started 2026-12-25)

The AWS account was closed by AWS over a verification problem, so the cloud
extension moves to Azure.

- **Account:** Pay-As-You-Go, billed in INR, no free credit and no spending
  limit. Every resource in this stage must cost ₹0: resource group, service
  principals, a custom role, Activity Log read through the REST API. No VMs,
  storage, Log Analytics, Event Hubs or Key Vault.
- **Budget:** `minisiem-budget`, ₹200/month, emails at 25% and 75% of actual
  spend and 100% of forecast. It alerts only; it does not stop charges.
- **Tools:** Azure CLI 2.94.1 and OpenTofu 1.13.13, installed under `~/.local`.
- **Plan:** OpenTofu baseline in `cloud/tofu/` (`azurerm` + `azuread`):
  `minisiem-rg`, a collector service principal limited to reading the
  Activity Log, a honeytoken service principal with no permissions. Then a
  collector polling the Activity Log into `cloud-*`, and detection rules.
- **Known limit:** the Activity Log records writes only, and Entra sign-in logs
  need a P1 licence through the API, so honeytoken use is seen when the
  credential tries to change something, not when it only reads.
