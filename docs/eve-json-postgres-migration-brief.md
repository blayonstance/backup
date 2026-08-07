# Prompt: migrate eve.json ingestion to PostgreSQL

Paste this whole file back to Claude when you're ready to start the migration.
It's written as a standalone briefing so a fresh session has everything it
needs without re-discovering the codebase from scratch.

---

## Status update (2026-07-12)

Since this brief was first written, a login/admin/email-digest feature
shipped (new files: `backend/admin.js`, `backend/alertMonitor.js`,
`backend/mailer.js`, `backend/riskScoring.js`,
`frontend/src/components/AdminSetup.jsx`,
`frontend/src/components/SettingsView.jsx`). Two things fell out of that
work that change the picture below:

1. **The `/api/alerts` full-dump bug got an interim JS-level fix, not the
   full Postgres fix.** `App.jsx` was calling `/api/alerts` with no params on
   every login, which returned the entire `eve.json` (all event types, no
   cap) -- this is what was actually causing the blank-screen crashes (see
   `docs/alerts-oom-blank-screen-todo.md`). As of this session, `/api/alerts`
   now takes `page`/`pageSize` params, sorts most-recent-first, and hard-caps
   `pageSize` at 200 server-side regardless of what's requested; the frontend
   (`App.jsx`, `AlertView.jsx`, `lib/api.js`) was updated to page through it
   instead of loading everything at once. **This only fixes response/transfer
   size** -- the backend still does a full `fs.readFileSync` + JSON-line-parse
   of the whole file into Node memory on cache miss (now in
   `backend/eventsCache.js`, still a single choke point, see below). The
   per-request-parse cost this brief was written to eliminate is unchanged;
   don't treat the pagination fix as having closed this out.

2. **A second, previously-unaccounted-for full-file read path was found and
   fixed.** `alertMonitor.js` (the new digest-email feature) was doing its
   own independent `fs.readFileSync` + parse of the entire `eve.json` on a
   60-second timer, completely separate from `server.js`'s cache -- two full
   parses running on overlapping schedules on a 2.7GB RAM box. The cache
   itself was pulled out of `server.js` into `backend/eventsCache.js`
   (exports `getCachedEvents()` / `watchEveFile()`) specifically so
   `alertMonitor.js` could share it instead of re-reading independently.
   **This means the "single choke point to swap" claim in the next section
   is now `eventsCache.js`, not inline code in `server.js`** -- re-verify
   nothing else grew its own independent read path before assuming that's
   still true.

Other things worth knowing before starting the migration:

- Real numbers as of this session: `eve.json` is 159MB, 244,051 total lines/
  events, 3,041 of them `alert` type. Consistent with the ~244k-line sample
  this brief was originally written against.
- Still open, unrelated to this migration but worth doing alongside it:
  `GET /api/extract-pcap` command injection (unfixed, unsanitized `exec()`);
  `backend/.env` is committed in git history with live secrets (`VT_KEY`,
  `GMAIL_APP_PASSWORD`, `SESSION_SECRET`) and needs rotating + gitignoring;
  the live admin account is still the placeholder `admin`/`testpassword123`
  credential (see `docs/admin-password-todo.md`). None of these block the
  migration, but a DB migration is a natural moment to also rotate secrets
  and fix the admin credential, since new DB credentials will be added to
  the same `.env` file.
- New routes since this brief was written -- `/api/admin/*`, `/api/login`,
  `/api/session`, `/api/logout` -- are session/admin-storage-backed (a
  separate small JSON file, `backend/data/admin.json`), not `eve.json`-backed.
  Out of scope for this migration unless you decide admin storage should
  also move to Postgres.

### What's actually left to do the full migration

1. Get a plan approved (still gating, see constraint 6 below) -- this brief
   is background, not an approved plan.
2. Stand up Postgres on RHEL: `dnf module` install, systemd unit, confirm
   whether SELinux needs a context adjustment for a non-default data
   directory, decide if firewalld needs a rule (probably not if the DB stays
   localhost-only to the backend).
3. Build the ingestion process: a standalone continuous tail of `eve.json`
   (handle log rotation) that batch-inserts into Postgres, plus a one-time
   backfill of the current 159MB file. Doesn't exist yet.
4. Build the JSONB-first `eve_events` schema (see "Recommended direction"
   below) with indexes on `flow_id`, `event_type`, `timestamp`, `(src_ip,
   dest_ip)`.
5. Convert every route handler off `getCachedEvents()` to `async`/`await`
   Postgres queries -- mechanical but touches every handler in `server.js`,
   plus `alertMonitor.js`'s scan loop.
6. Re-verify the two behaviors this brief calls out as previously-fixed
   (flow_id correlation in `/api/forensics`, the severity.js
   priority-inversion fix) survive the port, and that pagination in
   `/api/alerts` becomes real SQL `LIMIT`/`OFFSET` instead of the in-memory
   sort-then-slice added this session.
7. Decide `fast.log`'s fate explicitly (separate file, not `eve.json` --
   migrate it too or leave it as a direct file read).
8. Once DB-backed, decide whether `eventsCache.js` goes away entirely or
   keeps a short-lived query-result cache; `deduplicationEngine.js`'s logic
   doesn't need to change, only what feeds it.
9. Fix or explicitly re-flag `extract-pcap`'s command injection and the
   committed `.env` secrets as part of the same pass, rather than migrating
   around them.
10. Build the faceted event search endpoint (`/api/events`) that the 2026-07
    UI redesign depends on — full spec in the "Faceted event search" section
    at the bottom of this file. This is the redesign's deferred "stage 4"
    and is the first consumer of the DB that isn't a port of an existing
    route, so design the schema/indexes with it in mind from the start.

You are working on a Suricata-based network monitoring web app (RHEL
deployment). Right now the backend reads Suricata's `eve.json` log directly
off disk on every request. I want to migrate to this flow instead:

**Suricata → eve.json → ingestion process → PostgreSQL → backend (queries DB) → frontend (unchanged)**

Before proposing anything, read `backend/server.js`,
`backend/deduplicationEngine.js`, `frontend/src/components/ForensicsDetails.jsx`,
`frontend/src/components/AlertView.jsx`, and
`frontend/src/components/lib/severity.js` yourself to confirm current state —
the summary below is a snapshot from an earlier session and may have drifted.
Then use plan mode: this touches the API contract broadly and should not be
a silent refactor.

## Current architecture (as of this brief)

- `EVE_PATH = "/home/meeyyabello/logs/eve.json"` in `backend/server.js`.
  **Exactly one function touches the file**: `getCachedEvents()` —
  `fs.readFileSync`, JSON-line parse, in-memory cache (`eventsCache`,
  `CACHE_DURATION` = 5 min) invalidated via `fs.watch()`. This is good news:
  it's a single choke point to swap, not a scattered set of file reads.
- Every route handler calls `getCachedEvents()` **synchronously** (not
  `async`) and then does plain JS `.filter()/.map()/.sort()/.reduce()` over
  the full in-memory array. Swapping the data source to Postgres means every
  one of these handlers needs to become `async`/`await` — mechanical, but
  touches every route, not just one.
- Known active bug, not yet fixed: `GET /api/alerts` returns the **entire**
  eve.json as one JSON response (~166MB on the dataset tested) — this OOM
  killed the backend under test load on a 2.7GB RAM box. The DB migration is
  the natural place to fix this (paginate / filter server-side instead of
  dumping everything to the browser). Don't preserve this pattern.
- Routes currently backed by `getCachedEvents()`: `/api/alerts`,
  `/api/forensics`, `/api/flow-details/:flowId`, `/api/group-details`,
  `/api/alerts-deduplicated` (delegates to `deduplicationEngine.js`),
  `/api/dashboard-summary`. `/api/fastlog` reads a **separate** file
  (`fast.log`), not eve.json — decide explicitly whether that migrates too.
  `/api/geoip`, `/api/vt-lookup` are external lookups, unaffected.
  `/api/extract-pcap` has a **known, still-unfixed command-injection
  vulnerability** (unsanitized `exec()` with `src`/`dest` query params) —
  flagged in an earlier session, deliberately not fixed yet. Don't let the
  migration accidentally paper over it; fix it or re-flag it explicitly.
- `backend/deduplicationEngine.js` is pure in-memory JS logic (grouping/
  aggregation by flow or signature, `getEnhancedSeverity()`) operating on
  whatever array it's handed. Its *logic* doesn't need to change — only its
  input needs to come from a DB query result instead of the full file dump.
  Note `getEnhancedSeverity()` is a **frequency/volume-based** CRITICAL/HIGH/
  MEDIUM/LOW label — a different concept from Suricata's raw `alert.severity`
  field. Don't conflate the two when designing columns.
- `frontend/src/components/lib/severity.js` (added in a prior session) is
  the single source of truth for turning Suricata's raw `alert.severity`
  into a risk label/color, used by both `AlertView.jsx` and
  `ForensicsDetails.jsx`. **Suricata severity is priority-style: 1 = highest,
  3 = lowest** (verified against real data: severity 1 = "Attempted
  Administrator Privilege Gain", severity 3 = generic protocol-decode
  noise). This was previously implemented backwards and fixed — don't
  reintroduce the inversion when this logic touches the DB layer.
- `/api/forensics` + `ForensicsDetails.jsx` were rewritten in a prior session
  to correlate **all** eve.json event types sharing the same `flow_id`, not
  just the alert record — Suricata logs protocol context (http/tls/dns/ssh/
  fileinfo/quic/dhcp/snmp/anomaly) as **separate sibling log lines**
  correlated by `flow_id`, almost never embedded on the alert record itself.
  This flow_id correlation is central to that page's correctness and should
  become a SQL `WHERE flow_id = $1` (with an index) rather than being lost
  or weakened in the migration.
- `alert.action` was observed as 100% `"allowed"` in production data because
  Suricata runs in passive IDS mode here (no drop capability) — don't design
  around "blocked" being a common case; it may never occur on this
  deployment.

## eve.json shape (observed on a real ~244k-line sample — re-verify at migration time)

Event type volumes: `flow` (161k), `mdns` (66k), `dns` (3.8k), `alert` (3k),
`stats` (2.9k), `http` (1.4k), `fileinfo` (1.4k), `ssh` (1.4k), `tls` (697),
`quic` (582), `dhcp` (560), `anomaly` (268), `snmp` (79).

Common fields on every record: `timestamp`, `flow_id`, `event_type`,
`src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `ip_v`.

Type-specific nested objects vary a lot in shape and are not uniform across
event types (e.g. `alert.signature/severity/category/action/signature_id`,
`flow.pkts_toserver/state/reason/alerted`, `http.hostname/url/http_method`,
`tls.sni/ja3/ja4/subject`, `dns.queries/answers`,
`ssh.client/server.proto_version`, `fileinfo.filename/sha256/state`,
`quic.sni/ja3`, `dhcp.assigned_ip/hostname`, `snmp.pdu_type/community`,
`anomaly.type/event/layer`). Expect more event types to show up over time
(smtp, ftp, nfs, etc.) — the schema should accommodate new types without a
migration each time.

## Recommended direction (discussed, not yet built)

A **JSONB-first** schema over full normalization: one primary table (e.g.
`eve_events`) storing the complete parsed record in a `JSONB` column, plus
indexed plain/generated columns for the fields actually queried today:
`timestamp`, `flow_id`, `event_type`, `src_ip`, `dest_ip`, and severity
extracted from `alert->>'severity'` where applicable. Index at minimum
`flow_id`, `event_type`, `timestamp`, and a composite on `(src_ip, dest_ip)`.
This avoids a bigger, riskier one-table-per-event-type redesign while still
fixing the real problem (everything currently gets loaded into Node memory
and filtered in JS). Revisit full normalization later only if JSONB query
performance actually becomes a problem.

## Constraints for this work

1. Preserve backend route response shapes (or change them deliberately and
   coordinate with the frontend) — the frontend never touches eve.json or
   the DB directly, only backend REST endpoints, so it should need zero
   changes if contracts are preserved.
2. Fix the `/api/alerts` full-dump pattern as part of this migration
   (pagination/filtering server-side), don't just relocate the bug.
3. The ingestion process (tail eve.json → insert into Postgres) is net-new
   code — it doesn't exist yet. Handle log rotation. Reuse the JSON-line
   parsing already implicit in `getCachedEvents()` as a starting point, but
   it needs to become a standalone continuous process, not a per-request
   file read.
4. RHEL-specific concerns to address explicitly: Postgres install path
   (appstream/dnf module), a systemd unit for the ingester process, SELinux
   implications if any, firewalld if the DB needs to be reachable beyond
   localhost.
5. Preserve the two fixes from the prior forensics-page session: flow_id-
   based correlation in `/api/forensics`, and the shared `severity.js`
   scoring/coloring convention used by both `AlertView` and
   `ForensicsDetails`. Treat regressing either as a bug in the migration.
6. Get a plan approved before touching schema or backend code.

## Faceted event search (UI redesign "stage 4" — deferred to this migration)

### Context (added 2026-07-27)

A UI redesign shipped in stages on the `ui-redesign` branch (restore point:
`main` @ tag `pre-ui-redesign`). Stages 1–3 are done: cool-slate design
tokens in `frontend/src/index.css`, a lean two-group sidebar (Explore:
Alerts/Fast log · System: Settings), and a triage-styled `AlertView.jsx`
(Grouped/Raw segmented control, severity stripes + risk scores, category
bars instead of a pie).

The design decision that matters here: **per-protocol nav pages were
deliberately removed in favor of one global search with facets.** The old
sidebar concept had an entry per event type (DNS, HTTP, TLS, QUIC, mDNS,
SNMP, DHCP, flow, fileinfo); the approved design replaces all of them with
a topbar search box where `event: tls` (or a facet chip) narrows results to
that protocol. The per-protocol view components (`DnsView.jsx`,
`TlsView.jsx`, `HttpView.jsx`, etc.) still exist in the repo, unrouted —
their purpose-built column layouts (JA3 hashes for TLS, queries/answers for
DNS, etc.) should be reused as per-facet column renderers, not discarded
for one generic table. `SearchView.jsx` is currently a stub page routed at
`/search`; it becomes the results page.

**Why this waits for Postgres:** searching/faceting across all ~244k events
of every type cannot be built on `getCachedEvents()` (full-file parse into
Node memory) without recreating the OOM class of bug this migration exists
to fix. Don't build an interim file-backed version; build it DB-backed.

### API contract to build: `GET /api/events`

Query params (all optional, AND-combined):

- `event_type` — the facet; exact match on one type (`alert`, `dns`, `tls`,
  `http`, `flow`, `mdns`, `quic`, `dhcp`, `snmp`, `anomaly`, `fileinfo`,
  `ssh`, `stats`). Omitted = all types.
- `q` — free-text substring match, case-insensitive, over the human-searchable
  text fields: `alert.signature`, `http.hostname`, `http.url`, `tls.sni`,
  `quic.sni`, `dns.queries[].rrname`, `fileinfo.filename`, `dhcp.hostname`.
  Also match CVE ids (users will paste `CVE-2024-6409`; signatures and
  `alert.metadata.cve` carry them — normalize `_`/`-` like
  `normalizeCveId()` in `server.js` does).
- `src_ip`, `dest_ip` — exact match. `ip` — convenience param matching either.
- `flow_id` — exact match (users paste these from forensics).
- `from`, `to` — ISO timestamp range.
- `page` / `pageSize` — same convention as `/api/alerts`: most-recent-first,
  `pageSize` hard-capped at 200 server-side. Response shape mirrors
  `/api/alerts`: `{ events, total, page, totalPages }`. `requireAuth`,
  `credentials: "include"` — same as every other route.

Also useful and cheap once DB-backed: `GET /api/event-type-counts`
(`SELECT event_type, count(*) ... GROUP BY 1`) so facet chips and any nav
badges can show live counts without a full scan (the sidebar currently only
has an alerts count threaded from the paged alerts response).

### Schema/index implications for `eve_events`

On top of the indexes already planned (`event_type`, `timestamp`, `flow_id`,
`(src_ip, dest_ip)`):

- The `q` search should be backed by `pg_trgm` GIN index(es), not raw
  unindexed `ILIKE`. Simplest robust approach: a generated/maintained
  `search_text` text column concatenating the searchable fields listed above
  at ingest time, with one trigram index on it — avoids a forest of
  per-field expression indexes over JSONB paths. At ~244k rows either would
  work; `search_text` stays simple as new event types add fields.
- Facet + time queries are always `WHERE event_type = $1 ... ORDER BY
  timestamp DESC LIMIT/OFFSET` — a composite `(event_type, timestamp DESC)`
  index serves this better than two separate ones; consider it instead of
  (not in addition to) the standalone `event_type` index.
- Type-specific display columns (JA3, DNS answers, etc.) come out of the
  JSONB payload per row at render time — no extra columns or indexes needed
  for display, only for filtering.

### Frontend work that pairs with it

- Topbar search box (global, in `Navbar.jsx`) with facet-chip UI — typing
  `event: tls` or clicking a suggested facet adds a chip; free text goes to
  `q`. Enter navigates to `/search` with the query in URL params (so
  searches are shareable/bookmarkable and survive refresh).
- `SearchView.jsx` (stub today) renders the paged results: a lean common
  column set (time, type, src → dst) plus per-facet columns pulled from the
  existing protocol view components when a single `event_type` facet is
  active.
- Keep the design-system conventions from stages 1–3: `font-mono-data` for
  all data values, severity conventions from `lib/severity.js` untouched,
  facet chips styled like the mock (see the redesign artifact / this repo's
  git history on `ui-redesign`).
