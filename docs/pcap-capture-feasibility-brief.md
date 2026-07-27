# Prompt: enable real packet capture on the RHEL Suricata sensor

Paste this whole file back to Claude when you're on the RHEL build and ready
to do this. It's written as a standalone briefing so a fresh session has
everything it needs without re-discovering the codebase or re-running the
same checks from scratch.

---

## Status as of 2026-07-27 (session this brief was written in)

Discussed feasibility of adding a "download packet capture" option to the
forensics/alert UI. Conclusion: **not feasible from what the app currently
has** — this is a Suricata-sensor-config problem first, an app-code problem
second. Confirmed directly against the real environment (not guessed):

- Scanned the first ~3,000 `alert` events in the real
  `/home/meeyyabello/logs/eve.json` (166MB, dev-box copy of the sensor's
  log) — **zero** had a `packet` or `payload` field. Suricata's `eve-log`
  alert output is not configured to embed per-alert packet bytes.
- `find / -iname "*.pcap"` and `find / -iname "suricata.yaml"` on this dev
  box both returned nothing. There is no rotated pcap store and no Suricata
  config file here — this dev box only has copies of `eve.json` and
  `fast.log`, not a live sensor.
- The app already has a route that *assumes* packet capture exists and is
  broken today: `backend/server.js` (`/api/extract-pcap`, was around line
  1143 in the July session — **re-read the file, don't trust the line
  number**) does
  `exec('tcpdump -r capture.pcap -w ' + outFile + ' "src ' + src + ' and dst ' + dest + '"')`
  where `src`/`dest` come straight from unsanitized query params. Two
  separate problems, both still open:
  1. **Command injection** — `src`/`dest` are interpolated directly into a
     shell string. Flagged previously in
     [[project-postgres-migration]] brief (`docs/eve-json-postgres-migration-brief.md`)
     as a known, deliberately-unfixed vuln. Don't fix this in isolation
     without also fixing problem 2, since the whole route needs rework
     anyway.
  2. **Nonexistent input file** — it reads from a hardcoded relative
     `capture.pcap` that does not exist anywhere. Even with clean input this
     route 500s every time. This isn't a bug in the exec call, it's because
     no packet capture pipeline exists upstream to produce that file.

## What "it's feasible" actually requires

A packet-download feature needs Suricata (or a sidecar process) to actually
persist packet bytes somewhere, matched to a timeframe/flow. Pick one on the
RHEL box, this is a decision to make with the user, not something to just
implement:

**Option A — per-alert embedded packet (`eve-log` `packet: yes`)**
- Suricata config change only (`suricata.yaml`, `outputs: - eve-log: ...
  types: - alert: packet: yes` — verify exact key name/nesting against the
  Suricata version actually installed on the RHEL box, this drifts between
  major versions).
- Cheapest to ship: the base64 packet bytes just show up as a new field on
  the alert JSON already flowing through `eventsCache.js` → `/api/forensics`
  / `/api/alerts`. No new backend route needed, no separate storage/rotation
  to manage, no `tcpdump`/`exec()` at all — decode base64 → serve as
  `.pcap`/download in the existing forensics detail response.
- Real limitation to tell the user explicitly: this is **one packet** (the
  packet that triggered the signature match), not the full conversation.
  Fine for "what triggered this," useless for "show me the whole session."

**Option B — full rotating capture (`pcap-log`) + flow lookup**
- Suricata config change: enable its built-in `pcap-log` output module,
  which continuously writes rotating pcap files (size- or time-based
  rotation) to a directory on disk.
- Needs capacity planning on RHEL: this is full packet capture, not just
  metadata — disk usage will be dramatically higher than `eve.json` alone.
  Get real interface throughput numbers on that box before picking a
  rotation size/retention window, don't guess a default.
- Backend work (net-new): given a `flow_id` (or timestamp + 5-tuple) from an
  alert, figure out *which* rotated pcap file covers that time window
  (`ls`+`stat` by mtime, or Suricata's own file-naming convention which
  includes a timestamp), then run something like
  `tcpdump -r <that specific file> -w <outFile> "host <src> and host <dest> and port <port>"`
  reading from the resolved real file — never a fixed `capture.pcap`.
  Filter values must be validated/allowlisted (numeric IPs/ports only, no
  raw interpolation) before hitting `exec()`/`execFile()` — prefer
  `execFile()` with an argv array over `exec()` with a shell string
  specifically to kill the injection class, not just escape it.
- Gives full-flow replay (real value for forensics), at the cost of a real
  capture-storage subsystem to build and maintain.

**Option C — sidecar `dumpcap`/`tshark` capture process, independent of
Suricata**
- Same tradeoffs as B (rotation, storage, flow→file lookup) but decoupled
  from Suricata's own capture path — only worth it if there's a reason not
  to use Suricata's built-in `pcap-log` (e.g. wanting a different rotation
  policy or a separate retention tier). Default to B unless the user has a
  specific reason to prefer this.

No option is "free" — this is fundamentally new capability at the sensor
layer, not a frontend/backend-only feature. The app-side work (a real
`/api/extract-pcap` replacement) only starts making sense once one of these
is chosen and actually running on the RHEL box.

## What to check first when this session starts

1. Confirm current Suricata version and `suricata.yaml` location on the RHEL
   box (`suricata --build-info` or `rpm -qi suricata`, find the actual
   config path — don't assume a path from this brief).
2. Confirm available disk (and whether it's a dedicated volume/mount) for
   pcap storage if B or C is chosen — this determines the realistic
   rotation/retention window.
3. Ask the user which option they actually want (A alone, B, or A+B
   together — A is cheap enough there's no reason not to also have it even
   if B is built). Don't default to building B without confirming the
   storage budget with the user first, since that's a resource commitment
   on a shared box.
4. Re-read `backend/server.js`'s current `/api/extract-pcap` and
   `/api/forensics` handlers fresh — both may have drifted since this brief
   was written 2026-07-27.
5. Whatever gets built, thread it through the existing `flow_id`-based
   correlation from [[forensics-details-redesign]]
   (`docs/` — check if a brief for that exists, otherwise it's summarized in
   memory) — the forensics page already groups sibling events by `flow_id`;
   packet capture should hang off that same key, not a new lookup scheme.

## Constraints for this work

1. Get the storage/retention budget and which option (A/B/C) explicitly
   agreed with the user before writing capture-side config or backend code
   — this is infrastructure commitment on a shared RHEL box, not a
   reversible code change.
2. Whatever replaces `/api/extract-pcap`, fix the command-injection pattern
   as part of the same change (`execFile()` with an argv array, validated
   numeric IP/port inputs) — don't ship a new pcap route with the same class
   of bug.
3. Preserve `flow_id` as the correlation key so this integrates with the
   existing forensics page rather than becoming a parallel lookup path.
4. If Option A is built, be explicit with the user that it's single-packet,
   not full-flow — don't let the UI imply more than it delivers.
