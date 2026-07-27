# Blank white screen after login (alerts load OOM)

## Symptom
After logging in, while the app is waiting for alerts to load, the whole
site goes blank/pure white. No error shown in the UI.

## Root cause
`GET /api/alerts` (`backend/server.js:572`) returns the entire parsed
`eve.json` as one JSON array when called with no query params — no
filtering, no pagination, no cap.

`frontend/src/App.jsx` calls this immediately on login:
- `useEffect` at `App.jsx:101` fires `load()` as soon as
  `authStatus === "authenticated"`.
- `load()` calls `fetchAllEvents()` (`frontend/src/components/lib/api.js:7`),
  which hits `GET /api/alerts` with no params.
- The response is bucketed client-side by `event_type` into React state.

This was already flagged as a known open bug during the 2026-07-08
forensics redesign work (see repo memory `project_forensics_details_redesign`):
`eve.json` is ~159MB+ and growing, and dumping it whole previously OOM-killed
the backend during testing.

## Why it manifests as a blank white page
Machine specs: 2.7GB total RAM, ~979MB free at time of investigation, node
backend already at ~862MB RSS just from caching the file in memory. Sending/
parsing a 159MB+ JSON blob either:
- OOM-kills the Node backend mid-request, or
- Exhausts the browser tab's memory while `res.json()` parses and `App.jsx`
  buckets the array into state.

Neither failure is caught by an error boundary, so the page just goes blank
instead of showing an error.

## Options discussed (not yet decided)
1. **Quick mitigation** — change the initial load to fetch only `alert`
   events (and only recent ones) by default instead of the full dump; lazy-
   load other event types (`flow`, `dns`, `tls`, etc.) only when a view
   actually needs them. Add a server-side hard cap as a backstop. Smaller,
   contained change (`App.jsx` + `server.js`).
2. **Real pagination/streaming** — add cursor/pagination params to
   `/api/alerts` and rework the frontend data layer to page through results
   instead of loading everything into memory. More correct long-term, touches
   more files, needs more testing.
3. **Safety cap only** — cap `/api/alerts` server-side at the most recent N
   events with no frontend changes. Stops the crash but you'd only ever see
   the newest slice of events, and dedup/forensics logic that assumes access
   to the full dataset may behave differently.

## Status
Not yet fixed as of 2026-07-11. Revisit when the user says to go through
this file. Related open items in the same area: `GET /api/extract-pcap`
command-injection via unsanitized `exec()` (also unfixed — see
`project_forensics_details_redesign` memory).
