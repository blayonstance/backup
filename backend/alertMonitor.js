// alertMonitor.js - Watches eve.json for new alerts and emails the admin
// when something MEDIUM risk or above shows up. CRITICAL alerts email
// instantly (with a per-condition cooldown so a repeating CRITICAL rule
// can't flood the inbox); MEDIUM/HIGH are batched into a periodic digest,
// since a single repeated signature can fire thousands of times in this
// deployment's real eve.json (see the OpenSSH banner-leak rule) and a
// one-email-per-occurrence design would be unusable.
//
// Reads through the shared eventsCache (backend/eventsCache.js) rather than
// doing its own independent fs.readFileSync + parse of the whole eve.json on
// every scan tick. It used to do the latter, which meant two full-file
// parses (this loop's 60s tick and server.js's own cache) running on
// overlapping schedules -- a real contributor to the OOM blank-screen bug,
// see docs/alerts-oom-blank-screen-todo.md.

import { calculateRiskScore, getRiskLevel } from "./riskScoring.js";
import { readAdmin } from "./admin.js";
import { getCachedEvents } from "./eventsCache.js";
import {
  sendAlertEmail,
  buildCriticalAlertEmail,
  buildDigestEmail,
} from "./mailer.js";

const SCAN_INTERVAL_MS = (Number(process.env.SCAN_INTERVAL_SECONDS) || 60) * 1000;
const CRITICAL_COOLDOWN_MS = 10 * 60 * 1000;
const SEEN_KEY_TTL_MS = 48 * 60 * 60 * 1000; // bound memory growth on long-running process

const seenAlertKeys = new Map(); // occurrenceKey -> firstSeenAt (ms)
const criticalLastSent = new Map(); // groupKey -> last sent (ms)
const digestQueue = new Map(); // groupKey -> { signature, riskLevel, count, lastSeen, example }

// Checked against admin.digestIntervalMinutes on every scan tick (rather
// than a fixed setInterval) so changing the setting in the UI takes effect
// without a restart -- granularity is however often scanForNewAlerts runs.
let lastDigestFlushAt = Date.now();

function occurrenceKey(ev) {
  return `${ev.timestamp}|${ev.flow_id}|${ev.alert?.signature_id}`;
}

// Mirrors server.js's inline createAlertKey "signature" mode: group by
// attack type + src/dest so a flood of one signature becomes one digest
// line with a count, not hundreds of lines.
function groupKey(ev) {
  const sig = ev.alert?.signature || "unknown";
  return `${sig}|${ev.src_ip || "unknown"}|${ev.dest_ip || "unknown"}|${
    ev.dest_port || "unknown"
  }`;
}

function readAlertEvents() {
  return getCachedEvents().filter((ev) => ev.event_type === "alert");
}

function pruneSeenKeys() {
  const cutoff = Date.now() - SEEN_KEY_TTL_MS;
  for (const [key, firstSeenAt] of seenAlertKeys) {
    if (firstSeenAt < cutoff) seenAlertKeys.delete(key);
  }
}

async function scanForNewAlerts() {
  const admin = readAdmin();
  if (!admin?.email) return; // nothing to notify, don't bother scanning

  const events = readAlertEvents();
  const now = Date.now();

  for (const ev of events) {
    const key = occurrenceKey(ev);
    if (seenAlertKeys.has(key)) continue;
    seenAlertKeys.set(key, now);

    const score = calculateRiskScore(ev);
    const riskLevel = getRiskLevel(score);
    if (riskLevel === "LOW") continue;

    if (riskLevel === "CRITICAL") {
      const gk = groupKey(ev);
      const last = criticalLastSent.get(gk) || 0;
      if (now - last < CRITICAL_COOLDOWN_MS) continue;
      criticalLastSent.set(gk, now);

      const { subject, html } = buildCriticalAlertEmail(ev, score, riskLevel);
      sendAlertEmail({ to: admin.email, subject, html }).then((res) => {
        if (res.ok) console.log(`📧 CRITICAL alert emailed: ${ev.alert?.signature}`);
      });
      continue;
    }

    // MEDIUM / HIGH -> queue for digest
    const gk = groupKey(ev);
    const existing = digestQueue.get(gk);
    if (existing) {
      existing.count += 1;
      existing.lastSeen = ev.timestamp;
      if (riskLevel === "HIGH" && existing.riskLevel !== "HIGH") {
        existing.riskLevel = "HIGH";
      }
    } else {
      digestQueue.set(gk, {
        signature: ev.alert?.signature || "Unknown signature",
        riskLevel,
        count: 1,
        lastSeen: ev.timestamp,
        example: {
          signature: ev.alert?.signature,
          src_ip: ev.src_ip,
          dest_ip: ev.dest_ip,
          flow_id: ev.flow_id,
          timestamp: ev.timestamp,
        },
      });
    }
  }

  pruneSeenKeys();

  const digestIntervalMs = (admin.digestIntervalMinutes || 15) * 60 * 1000;
  if (now - lastDigestFlushAt >= digestIntervalMs) {
    lastDigestFlushAt = now;
    flushDigest();
  }
}

async function flushDigest() {
  if (digestQueue.size === 0) return;
  const admin = readAdmin();
  if (!admin?.email) {
    digestQueue.clear();
    return;
  }

  const groups = [...digestQueue.values()].sort((a, b) =>
    a.riskLevel === b.riskLevel ? b.count - a.count : a.riskLevel === "HIGH" ? -1 : 1
  );
  digestQueue.clear();

  const { subject, html } = buildDigestEmail(groups);
  const res = await sendAlertEmail({ to: admin.email, subject, html });
  if (res.ok) {
    console.log(`📧 Digest emailed: ${groups.length} group(s)`);
  }
}

export function initAlertMonitor() {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    console.log("⚠️  Alert email monitor: GMAIL credentials not set — disabled");
    return;
  }

  // Baseline: mark everything currently in eve.json as already-seen so
  // startup doesn't replay months of history as "new" alerts.
  const events = readAlertEvents();
  const now = Date.now();
  for (const ev of events) {
    seenAlertKeys.set(occurrenceKey(ev), now);
  }
  console.log(
    `📧 Alert email monitor: baselined ${events.length} existing alert(s), watching for new ones`
  );

  lastDigestFlushAt = now;
  setInterval(scanForNewAlerts, SCAN_INTERVAL_MS);
}
