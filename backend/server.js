import express from "express";
import fs from "fs";
import cors from "cors";
import fetch from "node-fetch";
import geoip from "geoip-lite";
import dotenv from "dotenv";
import session from "express-session";
import { exec } from "child_process";
import {
  adminExists,
  readAdmin,
  createAdmin,
  verifyPassword,
  updateAdminSettings,
} from "./admin.js";
import { initAlertMonitor } from "./alertMonitor.js";
import { sendAlertEmail, buildTestEmail } from "./mailer.js";
import { getCachedEvents, watchEveFile } from "./eventsCache.js";

dotenv.config();

const app = express();

app.use(cors({ origin: "http://localhost:5173", credentials: true }));
app.use(express.json());

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: false, // set true once this is served over HTTPS
      maxAge: 8 * 60 * 60 * 1000, // 8 hours
    },
  })
);

function requireAuth(req, res, next) {
  if (req.session?.authenticated) return next();
  res.status(401).json({ error: "Not authenticated" });
}

/* ─────────────────────────────────────────────────────────────
   ADMIN ACCOUNT / AUTH
────────────────────────────────────────────────────────────── */

app.get("/api/admin/exists", (req, res) => {
  res.json({ exists: adminExists() });
});

app.post("/api/admin/setup", (req, res) => {
  if (adminExists()) {
    return res.status(409).json({ ok: false, error: "Admin account already exists" });
  }
  const { username, password, email } = req.body || {};
  if (!username || !password || !email) {
    return res.status(400).json({ ok: false, error: "username, password, and email are required" });
  }
  if (password.length < 8) {
    return res.status(400).json({ ok: false, error: "Password must be at least 8 characters" });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, error: "Invalid email address" });
  }

  createAdmin({ username, password, email });
  req.session.authenticated = true;
  req.session.username = username;
  res.json({ ok: true });
});

app.post("/api/login", (req, res) => {
  if (!adminExists()) {
    return res.status(400).json({ ok: false, error: "No admin account has been set up yet" });
  }
  const { username, password } = req.body || {};
  const admin = readAdmin();

  if (username !== admin.username || !verifyPassword(password || "", admin)) {
    return res.json({ ok: false, error: "Invalid credentials" });
  }

  req.session.authenticated = true;
  req.session.username = admin.username;
  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/session", (req, res) => {
  if (!req.session?.authenticated) return res.json({ authenticated: false });
  const admin = readAdmin();
  res.json({
    authenticated: true,
    username: req.session.username,
    email: admin?.email || null,
  });
});

app.get("/api/admin/settings", requireAuth, (req, res) => {
  const admin = readAdmin();
  res.json({
    username: admin.username,
    email: admin.email,
    digestIntervalMinutes: admin.digestIntervalMinutes,
  });
});

app.put("/api/admin/settings", requireAuth, (req, res) => {
  const { email, digestIntervalMinutes } = req.body || {};
  const updates = {};

  if (email !== undefined) {
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ ok: false, error: "Invalid email address" });
    }
    updates.email = email;
  }

  if (digestIntervalMinutes !== undefined) {
    const n = Number(digestIntervalMinutes);
    if (!Number.isFinite(n) || n < 1 || n > 1440) {
      return res.status(400).json({
        ok: false,
        error: "Digest interval must be between 1 and 1440 minutes",
      });
    }
    updates.digestIntervalMinutes = n;
  }

  if (Object.keys(updates).length === 0) {
    return res.status(400).json({ ok: false, error: "Nothing to update" });
  }

  const admin = updateAdminSettings(updates);
  res.json({
    ok: true,
    email: admin.email,
    digestIntervalMinutes: admin.digestIntervalMinutes,
  });
});

// Lets the Settings page verify the Gmail app-password + notification
// address actually work, without waiting on a real detection to trigger
// alertMonitor.js's scan loop.
app.post("/api/admin/test-email", requireAuth, async (req, res) => {
  const admin = readAdmin();
  if (!admin?.email) {
    return res.status(400).json({
      ok: false,
      error: "Set and save a notification email above first",
    });
  }

  const { subject, html } = buildTestEmail();
  const result = await sendAlertEmail({ to: admin.email, subject, html });
  res.json(result);
});

const EVE_PATH = "/home/meeyyabello/logs/eve.json";
const FAST_LOG_PATH = "/home/meeyyabello/logs/fast.log";

/* ─────────────────────────────────────────────────────────────
   THREAT INTEL ENRICHMENT (CVE / MITRE ATT&CK / exploit refs)
────────────────────────────────────────────────────────────── */

const CWE_ATTACK_MAP = JSON.parse(
  fs.readFileSync(new URL("./data/cwe-attack-map.json", import.meta.url))
);
const CATEGORY_ATTACK_MAP = JSON.parse(
  fs.readFileSync(new URL("./data/category-attack-map.json", import.meta.url))
);

const cveCache = new Map(); // cveId -> { data, cachedAt }
const CVE_CACHE_TTL = 48 * 60 * 60 * 1000; // NVD data is near-static
const NVD_API_KEY = process.env.NVD_API_KEY;

function normalizeCveId(raw) {
  if (!raw) return null;
  const id = String(raw).toUpperCase().replace(/_/g, "-").trim();
  return /^CVE-\d{4}-\d{4,}$/.test(id) ? id : null;
}

function mapCwesToAttack(cweIds) {
  const seen = new Set();
  const out = [];
  for (const cwe of cweIds) {
    const techniques = CWE_ATTACK_MAP[cwe];
    if (!techniques) continue;
    for (const t of techniques) {
      if (seen.has(t.id)) continue;
      seen.add(t.id);
      out.push({ ...t, source: "cwe-capec", via: cwe });
    }
  }
  return out;
}

function mapCategoryToAttack(category) {
  if (!category) return [];
  const techniques = CATEGORY_ATTACK_MAP[category];
  if (!techniques) return [];
  return techniques.map((t) => ({ ...t, source: "keyword-fallback", via: category }));
}

function mergeAttackTechniques(cweTechniques, categoryTechniques) {
  const seen = new Set(cweTechniques.map((t) => t.id));
  const merged = [...cweTechniques];
  for (const t of categoryTechniques) {
    if (seen.has(t.id)) continue;
    seen.add(t.id);
    merged.push(t);
  }
  return merged;
}

async function fetchCveFromNvd(cveId) {
  const cached = cveCache.get(cveId);
  if (cached && Date.now() - cached.cachedAt < CVE_CACHE_TTL) {
    return { ...cached.data, cached: true };
  }

  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(
    cveId
  )}`;
  const headers = NVD_API_KEY ? { apiKey: NVD_API_KEY } : {};
  const resp = await fetch(url, { headers });

  if (!resp.ok) {
    throw new Error(`NVD responded ${resp.status}`);
  }

  const json = await resp.json();
  const item = json?.vulnerabilities?.[0]?.cve;
  if (!item) {
    throw new Error("CVE not found in NVD");
  }

  const description =
    item.descriptions?.find((d) => d.lang === "en")?.value || null;

  const metrics =
    item.metrics?.cvssMetricV31?.[0] ||
    item.metrics?.cvssMetricV30?.[0] ||
    item.metrics?.cvssMetricV2?.[0] ||
    null;
  const cvss = metrics
    ? {
        score: metrics.cvssData?.baseScore ?? null,
        severity: metrics.cvssData?.baseSeverity || metrics.baseSeverity || null,
        vector: metrics.cvssData?.vectorString || null,
      }
    : null;

  const cweIds = [
    ...new Set(
      (item.weaknesses || [])
        .flatMap((w) => w.description || [])
        .filter((d) => d.lang === "en")
        .map((d) => d.value)
        .filter((v) => /^CWE-\d+$/.test(v))
    ),
  ];

  const references = { patches: [], advisories: [], exploits: [] };
  for (const ref of item.references || []) {
    const tags = (ref.tags || []).map((t) => t.toLowerCase());
    const entry = { url: ref.url, source: ref.source || null };
    if (tags.includes("patch")) references.patches.push(entry);
    else if (tags.includes("vendor advisory") || tags.includes("third party advisory"))
      references.advisories.push(entry);
    if (tags.includes("exploit")) references.exploits.push(entry);
  }

  const data = {
    cve: cveId,
    description,
    cvss,
    cweIds,
    references,
    published: item.published || null,
  };

  cveCache.set(cveId, { data, cachedAt: Date.now() });
  return { ...data, cached: false };
}

/* ─────────────────────────────────────────────────────────────
   FLOW-AWARE DEDUPLICATION ENGINE
────────────────────────────────────────────────────────────── */

/**
 * Create a unique key for grouping similar alerts
 * @param {Object} event - The alert event
 * @param {string} groupingMode - 'flow', 'signature', or 'hybrid'
 */
function createAlertKey(event, groupingMode = "flow") {
  if (!event || event.event_type !== "alert") return null;

  const signature = event.alert?.signature || "unknown";
  const srcIp = event.src_ip || "unknown";
  const destIp = event.dest_ip || "unknown";
  const destPort = event.dest_port || "unknown";
  const flowId = event.flow_id || "unknown";

  switch (groupingMode) {
    case "flow":
      // Each unique flow (connection/session) is treated separately.
      // Note: floods and repeated attack attempts often open a new
      // flow_id per packet/attempt, so this mode can barely deduplicate
      // them at all. Use it when you want per-session drill-down instead.
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    case "signature":
      // Group all alerts with same attack pattern, source, and destination
      // together, regardless of how many connections/flow_ids it spans
      // (RECOMMENDED - correctly collapses floods/repeated attempts from
      // the same source into a single row instead of one row per packet)
      return `${signature}|${srcIp}|${destIp}|${destPort}`;

    case "hybrid":
      // Balance between flow and signature grouping
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    default:
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;
  }
}

/**
 * Deduplicate alerts with flow awareness.
 *
 * This groups ALL alerts matching a key together regardless of how long ago
 * they occurred -- it used to also drop any alert more than `timeWindowMinutes`
 * (default 60) older than the single most recent alert in the whole input
 * array, which was silent and severe: against a static/historical eve.json
 * spanning many hours, that left ~1% of alerts eligible for grouping at all
 * (whichever slice happened to fall in the last hour of the dataset), making
 * severities that don't appear in that narrow slice look like they'd been
 * filtered out by deduplication itself. Deduplication should only collapse
 * repeat occurrences of the same alert -- it shouldn't implicitly drop alerts
 * by age (or, as a side effect, by whatever severities happen to cluster in
 * that age range).
 */
function deduplicateAlerts(alerts, options = {}) {
  const {
    groupingMode = "flow", // 'flow', 'signature', or 'hybrid'
  } = options;

  if (!Array.isArray(alerts) || alerts.length === 0) return [];

  const groups = new Map();

  alerts.forEach((alert) => {
    const key = createAlertKey(alert, groupingMode);
    if (!key) return;

    if (!groups.has(key)) {
      groups.set(key, {
        representativeAlert: alert,
        occurrences: [],
        firstSeen: alert.timestamp,
        lastSeen: alert.timestamp,
        count: 0,
        sourceIp: alert.src_ip,
        destIp: alert.dest_ip,
        destPort: alert.dest_port,
        signature: alert.alert?.signature,
        severity: alert.alert?.severity,
        flowId: alert.flow_id,
        uniqueFlowIds: new Set(),
        allAlerts: [],
      });
    }

    const group = groups.get(key);
    group.count++;
    group.uniqueFlowIds.add(alert.flow_id);
    group.allAlerts.push(alert);
    group.occurrences.push({
      timestamp: alert.timestamp,
      flow_id: alert.flow_id,
    });

    if (new Date(alert.timestamp) < new Date(group.firstSeen)) {
      group.firstSeen = alert.timestamp;
    }
    if (new Date(alert.timestamp) > new Date(group.lastSeen)) {
      group.lastSeen = alert.timestamp;
      group.representativeAlert = alert;
    }
  });

  // Convert to array and add flow count
  const result = Array.from(groups.values()).map((group) => ({
    ...group,
    uniqueFlowIds: Array.from(group.uniqueFlowIds),
    flowCount: group.uniqueFlowIds.size,
  }));

  return result.sort((a, b) => b.count - a.count);
}

function calculateFrequency(firstSeen, lastSeen, count) {
  const duration = (new Date(lastSeen) - new Date(firstSeen)) / 1000 / 60;
  if (duration < 0.1) return count;
  return parseFloat((count / duration).toFixed(2));
}

function getAttackPattern(firstSeen, lastSeen, count) {
  const durationMinutes =
    (new Date(lastSeen) - new Date(firstSeen)) / 1000 / 60;
  if (count === 1) return "single";
  if (durationMinutes < 1) return "burst";
  if (durationMinutes > 5) return "sustained";
  return "repeated";
}

function getEnhancedSeverity(aggregatedAlert) {
  // Severity must be strictly a function of the underlying alert's real
  // severity (alert.severity, via calculateRiskScore/getRiskLevel called
  // with no frequency/flowCount args) so it's identical to how the raw/
  // ungrouped view scores that same alert. Every alert folded into a given
  // group shares one signature/src/dest/port key and, empirically, one
  // alert.severity value, so this is lossless per group.
  //
  // Earlier versions passed count/flowCount into calculateRiskScore to
  // boost a group's score for repeated/coordinated attacks. That felt
  // reasonable but broke the invariant that dedup only changes grouping,
  // not severity: it could push a group's label (e.g. to CRITICAL) above
  // what any individual raw alert in it would ever score, so toggling
  // dedup off made that severity's count drop -- even after the first fix
  // for this bug, which removed the frequency-only bucketing but still
  // left this smaller frequency-boost-based drift (verified: weighting
  // each group's severity by its count reconciles exactly against the raw
  // per-alert severity counts only once the boost is removed entirely).
  // The frequency/flow multiplier is still a legitimate "how urgent is
  // this" signal -- it's exposed separately via the riskScore field
  // (calculateRiskScore(representativeAlert, count, flowCount)), which
  // does not claim to be "severity".
  const { representativeAlert } = aggregatedAlert;
  return getRiskLevel(calculateRiskScore(representativeAlert));
}

/* ─────────────────────────────────────────────────────────────
   RISK SCORING ENGINE
────────────────────────────────────────────────────────────── */

// Fallback only -- crude keyword guess at attack impact from the free-text
// signature, used when a rule doesn't carry the metadata below. Real ET/
// Suricata rules attach alert.metadata.signature_severity, which is an
// actual severity judgment from the rule authors (not a guess), so that's
// checked first in getImpactScore.
const IMPACT_SCORES = {
  trojan: 0.9,
  malware: 0.9,
  bruteforce: 0.8,
  "brute force": 0.8,
  exploit: 0.85,
  "sql injection": 0.9,
  xss: 0.7,
  scan: 0.4,
  "port scan": 0.4,
  suspicious: 0.6,
  protocol: 0.3,
  default: 0.5,
};

// alert.metadata.signature_severity, when present, is how the rule authors
// themselves rate impact -- e.g. an actual CVE-2014-6271 (Shellshock)
// exploit *attempt* is tagged "Major", while a passive "server responded
// with a vulnerable OpenSSH version" banner notice is tagged
// "Informational", even though both can carry the same alert.severity.
// Keyword-matching the signature text alone can't tell those apart (neither
// contains words like "exploit"), which was letting an active RCE attempt
// and a passive version banner land in the same MEDIUM bucket.
const SIGNATURE_SEVERITY_IMPACT = {
  critical: 1.0,
  major: 0.9,
  moderate: 0.6,
  minor: 0.35,
  informational: 0.2,
};

function getImpactScore(signature, metadata) {
  const sigSeverity = metadata?.signature_severity?.[0]?.toLowerCase();
  if (sigSeverity && sigSeverity in SIGNATURE_SEVERITY_IMPACT) {
    return SIGNATURE_SEVERITY_IMPACT[sigSeverity];
  }

  const sig = signature.toLowerCase();
  for (const [key, score] of Object.entries(IMPACT_SCORES)) {
    if (sig.includes(key)) return score;
  }
  return IMPACT_SCORES.default;
}

function calculateRiskScore(event, frequency = 1, flowCount = 1) {
  if (!event || event.event_type !== "alert") return 0;

  const severity = event.alert?.severity ?? 3;
  const signature = event.alert?.signature || "";
  const metadata = event.alert?.metadata;

  const severityWeight = severity === 1 ? 1.0 : severity === 2 ? 0.7 : 0.4;
  const impact = getImpactScore(signature, metadata);
  const confidence = 0.85;
  const freqMultiplier = Math.min(1 + Math.log10(frequency) / 2, 2.0);

  // Multiple flows indicate coordinated/sophisticated attack
  const flowMultiplier =
    flowCount > 1 ? Math.min(1 + Math.log10(flowCount) / 3, 1.5) : 1.0;

  let riskScore =
    severityWeight *
    impact *
    confidence *
    freqMultiplier *
    flowMultiplier *
    100;

  // A rule tagged CISA_KEV means CISA has confirmed this vulnerability is
  // being actively exploited in the wild -- an unambiguous critical signal
  // that shouldn't depend on the rest of the formula clearing the CRITICAL
  // threshold on its own.
  const tags = (metadata?.tag || []).map((t) => t.toLowerCase());
  if (tags.includes("cisa_kev")) riskScore = Math.max(riskScore, 90);

  return Math.min(Math.round(riskScore), 100);
}

function getRiskLevel(score) {
  if (score >= 76) return "CRITICAL";
  if (score >= 51) return "HIGH";
  if (score >= 21) return "MEDIUM";
  return "LOW";
}

/* ─────────────────────────────────────────────────────────────
   FILE OPERATIONS
────────────────────────────────────────────────────────────── */

watchEveFile();

function parseFastLog() {
  try {
    const lines = fs.readFileSync(FAST_LOG_PATH, "utf8").split("\n");
    return lines
      .filter((l) => l.includes("[**]"))
      .map((line) => {
        try {
          const [timestamp, rest] = line.split("  [**] ");
          const [sigAndRule, ipStr] = rest.split(" [**] ");
          const signature = sigAndRule.trim();
          if (!ipStr.includes(" -> ")) return null;
          const [src, dest] = ipStr.split(" -> ");
          const [src_ip, src_port] = src.split(":");
          const [dest_ip, dest_port] = dest.split(":");
          return {
            timestamp: timestamp.trim(),
            signature,
            src_ip,
            src_port,
            dest_ip,
            dest_port,
          };
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  } catch (err) {
    console.error("FAST.LOG parse error:", err.message);
    return [];
  }
}

/* ─────────────────────────────────────────────────────────────
   API ROUTES
────────────────────────────────────────────────────────────── */

app.use((req, res, next) => {
  res.setHeader("Content-Type", "application/json");
  next();
});

app.get("/api/health", (req, res) => res.json({ ok: true }));

// MAIN ALERTS ENDPOINT WITH FLOW-AWARE DEDUPLICATION
app.get("/api/alerts", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const type = req.query.event_type;
  const deduplicate = req.query.deduplicate === "true";
  const timeWindow = parseInt(req.query.timeWindow) || 60;
  // 'signature' collapses every occurrence of the same alert type from the
  // same source to the same destination into one row (correct for floods/
  // repeated attempts, where each packet/attempt gets its own flow_id).
  // 'flow' only collapses within a single connection - use it when you
  // specifically want per-session drill-down instead.
  const groupingMode = req.query.groupingMode || "signature"; // 'flow', 'signature', 'hybrid'

  // Hard cap regardless of what the client asks for -- this is the backstop
  // against ever again returning the whole eve.json in one response (see
  // docs/alerts-oom-blank-screen-todo.md). 10,000 is generous on purpose:
  // alert-type events are a small fraction of eve.json's total volume (3,041
  // of 244,051 events today, ~3MB of JSON) -- the OOM-causing case was always
  // the full *all-event-type* dump (159MB+), not a large alert-only response.
  // The Overview tab's stats need the complete alert set to stay consistent
  // with the deduplicated view (which already reflects everything), so this
  // cap needs to comfortably clear real alert volumes, not just one table page.
  const MAX_PAGE_SIZE = 10000;
  const page = Math.max(parseInt(req.query.page) || 1, 1);
  const pageSize = Math.min(
    Math.max(parseInt(req.query.pageSize) || 20, 1),
    MAX_PAGE_SIZE
  );

  let filtered = type ? events.filter((e) => e.event_type === type) : events;

  if (deduplicate && type === "alert") {
    const alerts = filtered.filter((e) => e.event_type === "alert");
    const deduplicated = deduplicateAlerts(alerts, {
      timeWindowMinutes: timeWindow,
      groupingMode,
    });

    return res.json({
      deduplicated: true,
      groupingMode,
      originalCount: alerts.length,
      deduplicatedCount: deduplicated.length,
      reductionPercentage: (
        ((alerts.length - deduplicated.length) / alerts.length) *
        100
      ).toFixed(1),
      alerts: deduplicated.map((agg) => ({
        ...agg.representativeAlert,
        _aggregated: {
          count: agg.count,
          flowCount: agg.flowCount,
          flowInfo:
            agg.flowCount > 1
              ? `${agg.flowCount} unique flows/sessions`
              : "Single flow",
          uniqueFlowIds: agg.uniqueFlowIds,
          firstSeen: agg.firstSeen,
          lastSeen: agg.lastSeen,
          frequency: calculateFrequency(agg.firstSeen, agg.lastSeen, agg.count),
          pattern: getAttackPattern(agg.firstSeen, agg.lastSeen, agg.count),
          enhancedSeverity: getEnhancedSeverity(agg),
          occurrences: agg.occurrences,
        },
      })),
    });
  }

  // Most-recent-first, paginated -- this replaces the old behavior of
  // dumping the entire matched array (previously the entire eve.json when
  // no event_type was given) in one response. See
  // docs/alerts-oom-blank-screen-todo.md for why that OOM'd the backend.
  const sorted = [...filtered].sort(
    (a, b) => new Date(b.timestamp) - new Date(a.timestamp)
  );
  const total = sorted.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const start = (page - 1) * pageSize;

  res.json({
    page,
    pageSize,
    total,
    totalPages,
    alerts: sorted.slice(start, start + pageSize),
  });
});

// DEDICATED DEDUPLICATION ENDPOINT WITH FLOW INFO
// Vulnerable-service intel for the alert list: if a group's rule carries a
// CVE id, attach the NVD CVSS rating so the UI can flag rows where a
// low-priority detection (e.g. a passive version-banner match) found a
// seriously-rated vulnerability. Serves only what's already in cveCache --
// a cache miss kicks off one background NVD fetch (deduped while in
// flight) and the row picks the rating up on the next 30s poll, so this
// route stays synchronous and never waits on NVD's unauthenticated rate
// limit.
const cveIntelInFlight = new Set();
function getCveIntelCached(event) {
  const alert = event?.alert;
  if (!alert) return null;

  let cveId = null;
  for (const raw of alert.metadata?.cve || []) {
    cveId = normalizeCveId(raw);
    if (cveId) break;
  }
  if (!cveId && alert.signature) {
    const m = alert.signature.match(/CVE[-_]\d{4}[-_]\d{4,}/i);
    if (m) cveId = normalizeCveId(m[0]);
  }
  if (!cveId) return null;

  const cached = cveCache.get(cveId);
  if (cached && Date.now() - cached.cachedAt < CVE_CACHE_TTL) {
    const cvss = cached.data.cvss;
    return {
      cve: cveId,
      score: cvss?.score ?? null,
      severity: cvss?.severity ?? null,
    };
  }

  if (!cveIntelInFlight.has(cveId)) {
    cveIntelInFlight.add(cveId);
    fetchCveFromNvd(cveId)
      .catch(() => {})
      .finally(() => cveIntelInFlight.delete(cveId));
  }
  return null;
}

app.get("/api/alerts-deduplicated", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const alerts = events.filter((e) => e.event_type === "alert");
  const timeWindow = parseInt(req.query.timeWindow) || 60;
  const groupingMode = req.query.groupingMode || "signature";

  const deduplicated = deduplicateAlerts(alerts, {
    timeWindowMinutes: timeWindow,
    groupingMode,
  });

  const formatted = deduplicated.map((agg) => {
    const frequency = calculateFrequency(
      agg.firstSeen,
      agg.lastSeen,
      agg.count
    );
    const pattern = getAttackPattern(agg.firstSeen, agg.lastSeen, agg.count);
    const duration = (
      (new Date(agg.lastSeen) - new Date(agg.firstSeen)) /
      1000 /
      60
    ).toFixed(1);

    return {
      signature: agg.signature,
      sourceIp: agg.sourceIp,
      destIp: agg.destIp,
      destPort: agg.destPort,
      flowId: agg.flowId,
      flowCount: agg.flowCount,
      flowInfo:
        agg.flowCount > 1 ? `${agg.flowCount} unique flows` : "Single flow",
      uniqueFlowIds: agg.uniqueFlowIds,
      count: agg.count,
      firstSeen: agg.firstSeen,
      lastSeen: agg.lastSeen,
      frequency: `${frequency} events/min`,
      pattern,
      duration: `${duration} min`,
      enhancedSeverity: getEnhancedSeverity(agg),
      riskScore: calculateRiskScore(
        agg.representativeAlert,
        agg.count,
        agg.flowCount
      ),
      occurrences: agg.occurrences,
      representativeAlert: agg.representativeAlert,
      allAlerts: agg.allAlerts, // ✨ ALL individual alerts for drill-down
      cveIntel: getCveIntelCached(agg.representativeAlert),
    };
  });

  res.json({
    groupingMode,
    originalCount: alerts.length,
    deduplicatedCount: formatted.length,
    reductionPercentage: (
      ((alerts.length - formatted.length) / alerts.length) *
      100
    ).toFixed(1),
    totalUniqueFlows: formatted.reduce((sum, a) => sum + a.flowCount, 0),
    alerts: formatted,
  });
});

// ALERT DETAIL WITH FLOW INFORMATION
app.get("/api/alert-detail/:timestamp", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const targetTime = decodeURIComponent(req.params.timestamp);
  const event = events.find((e) => e.timestamp === targetTime);

  if (!event) return res.status(404).json({ error: "Alert not found" });

  const alerts = events.filter((e) => e.event_type === "alert");
  const key = createAlertKey(event, "signature"); // Use signature grouping for related events

  // Find all related occurrences
  const related = alerts.filter((e) => createAlertKey(e, "signature") === key);

  // Count unique flows
  const uniqueFlows = new Set(related.map((a) => a.flow_id));
  const flowCount = uniqueFlows.size;

  const riskScore = calculateRiskScore(event, related.length, flowCount);
  const riskLevel = getRiskLevel(riskScore);

  const actions = [];
  if (riskScore >= 76) {
    actions.push("Block source IP immediately");
    actions.push("Investigate user account");
    actions.push("Capture network traffic");
    if (flowCount > 5)
      actions.push(
        "ALERT: Multiple attack sessions detected - possible coordinated attack"
      );
  } else if (riskScore >= 51) {
    actions.push("Monitor source IP");
    actions.push("Review logs for patterns");
    if (flowCount > 3) actions.push("Note: Multiple flows detected");
  } else {
    actions.push("Continue monitoring");
  }

  res.json({
    ...event,
    riskScore,
    riskLevel,
    confidence: 0.85,
    relatedEventCount: related.length,
    uniqueFlowCount: flowCount,
    uniqueFlows: Array.from(uniqueFlows),
    relatedEvents: related.slice(0, 10),
    recommendedActions: actions,
    deduplicationInfo: {
      totalOccurrences: related.length,
      uniqueFlows: flowCount,
      firstSeen: related[0]?.timestamp,
      lastSeen: related[related.length - 1]?.timestamp,
    },
  });
});

// Dashboard Summary
app.get("/api/dashboard-summary", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const alerts = events.filter((e) => e.event_type === "alert");

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  alerts.forEach((alert) => {
    const score = calculateRiskScore(alert);
    const level = getRiskLevel(score);
    severityCounts[level]++;
  });

  const recentAlerts = alerts
    .slice(-50)
    .reverse()
    .map((event) => ({
      timestamp: event.timestamp,
      signature: event.alert?.signature,
      src_ip: event.src_ip,
      dest_ip: event.dest_ip,
      flow_id: event.flow_id,
      riskScore: calculateRiskScore(event),
      riskLevel: getRiskLevel(calculateRiskScore(event)),
    }));

  const ipCounts = {};
  alerts.forEach((a) => {
    ipCounts[a.src_ip] = (ipCounts[a.src_ip] || 0) + 1;
  });

  const topIPs = Object.entries(ipCounts)
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  res.json({
    severityCounts,
    totalAlerts: alerts.length,
    recentAlerts,
    topIPs,
    lastUpdate: new Date().toISOString(),
  });
});

// GET ALL ALERTS IN A SPECIFIC FLOW GROUP
app.get("/api/flow-details/:flowId", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const flowId = req.params.flowId;

  // Find all alerts with this flow_id
  const flowAlerts = events.filter(
    (e) => e.event_type === "alert" && e.flow_id === parseInt(flowId)
  );

  if (flowAlerts.length === 0) {
    return res.status(404).json({ error: "Flow not found" });
  }

  // Sort by timestamp
  flowAlerts.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

  res.json({
    flowId: flowId,
    totalAlerts: flowAlerts.length,
    firstSeen: flowAlerts[0].timestamp,
    lastSeen: flowAlerts[flowAlerts.length - 1].timestamp,
    signature: flowAlerts[0].alert?.signature,
    sourceIp: flowAlerts[0].src_ip,
    destIp: flowAlerts[0].dest_ip,
    alerts: flowAlerts, // ALL individual alerts in this flow
  });
});

// GET ALL ALERTS IN A DEDUPLICATION GROUP (signature-based grouping)
app.get("/api/group-details", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const { signature, src_ip, dest_ip, dest_port } = req.query;

  if (!signature || !src_ip) {
    return res.status(400).json({ error: "signature and src_ip required" });
  }

  // Find all alerts matching this group
  const groupAlerts = events.filter((e) => {
    if (e.event_type !== "alert") return false;

    const sigMatch = e.alert?.signature === signature;
    const srcMatch = e.src_ip === src_ip;
    const destMatch = dest_ip ? e.dest_ip === dest_ip : true;
    const portMatch = dest_port ? e.dest_port == dest_port : true;

    return sigMatch && srcMatch && destMatch && portMatch;
  });

  if (groupAlerts.length === 0) {
    return res.status(404).json({ error: "Group not found" });
  }

  // Sort by timestamp
  groupAlerts.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

  // Get unique flows
  const uniqueFlows = new Set(groupAlerts.map((a) => a.flow_id));

  res.json({
    signature,
    sourceIp: src_ip,
    destIp: dest_ip || "any",
    destPort: dest_port || "any",
    totalAlerts: groupAlerts.length,
    uniqueFlows: Array.from(uniqueFlows),
    flowCount: uniqueFlows.size,
    firstSeen: groupAlerts[0].timestamp,
    lastSeen: groupAlerts[groupAlerts.length - 1].timestamp,
    alerts: groupAlerts, // ALL individual alerts in this group
  });
});

app.get("/api/fastlog", requireAuth, (req, res) => res.json(parseFastLog()));

// Event types that get correlated alongside an alert on the same flow.
const CORRELATED_EVENT_TYPES = [
  "flow",
  "http",
  "tls",
  "dns",
  "ssh",
  "fileinfo",
  "quic",
  "dhcp",
  "snmp",
  "anomaly",
];

app.get("/api/forensics", requireAuth, (req, res) => {
  const events = getCachedEvents();
  const { signature, src, dest, flow_id, timestamp } = req.query;

  let matchConfidence;
  let flowEvents;

  if (flow_id) {
    // Primary path: exact correlation by Suricata's own flow identifier.
    matchConfidence = "flow_id";
    const flowIdNum = Number(flow_id);
    flowEvents = events.filter((ev) => ev.flow_id === flowIdNum);
  } else {
    // Legacy/fallback path: no flow_id available (e.g. an old bookmarked
    // link). This can only approximate the right record since it matches
    // on IP pair rather than the actual flow, so it's flagged as such.
    matchConfidence = "heuristic";
    flowEvents = events.filter((ev) => {
      const sigMatch =
        signature && ev.alert?.signature
          ? ev.alert.signature === signature
          : true;
      const srcMatch = src ? ev.src_ip === src : true;
      const destMatch = dest ? ev.dest_ip === dest : true;
      return sigMatch && srcMatch && destMatch;
    });
  }

  const alerts = flowEvents.filter((ev) => ev.event_type === "alert");

  // Prefer the alert matching the requested signature (a flow can carry
  // more than one distinct alert); fall back to the closest by timestamp,
  // then to whichever alert we found first.
  let anchor = null;
  if (alerts.length > 0) {
    anchor =
      alerts.find((a) => !signature || a.alert?.signature === signature) ||
      null;

    if (!anchor && timestamp) {
      const target = new Date(timestamp).getTime();
      anchor = alerts.reduce((closest, a) => {
        const t = new Date(a.timestamp).getTime();
        const closestT = new Date(closest.timestamp).getTime();
        return Math.abs(t - target) < Math.abs(closestT - target)
          ? a
          : closest;
      }, alerts[0]);
    }

    if (!anchor) anchor = alerts[0];
  }

  const otherAlerts = anchor
    ? alerts.filter((a) => a !== anchor)
    : alerts;

  const correlated = {};
  for (const type of CORRELATED_EVENT_TYPES) {
    correlated[type] = flowEvents.filter((ev) => ev.event_type === type);
  }

  res.json({
    matchConfidence,
    anchor,
    otherAlerts,
    correlated,
  });
});

app.get("/api/threat-intel", requireAuth, async (req, res) => {
  const cveId = normalizeCveId(req.query.cve);
  const category = req.query.category || null;

  if (!cveId && !category) {
    return res.json({ ok: false, error: "cve or category required" });
  }

  const categoryTechniques = mapCategoryToAttack(category);

  if (!cveId) {
    // No CVE on this alert -- category/keyword mapping only, no NVD call.
    return res.json({
      ok: true,
      cve: null,
      attack: categoryTechniques,
      exploitLinks: [],
    });
  }

  try {
    const cveData = await fetchCveFromNvd(cveId);
    const cweTechniques = mapCwesToAttack(cveData.cweIds);
    const attack = mergeAttackTechniques(cweTechniques, categoryTechniques);

    res.json({
      ok: true,
      ...cveData,
      attack,
      exploitLinks: [
        `https://www.exploit-db.com/search?cve=${encodeURIComponent(cveId)}`,
        `https://github.com/search?q=${encodeURIComponent(cveId)}&type=repositories`,
      ],
    });
  } catch (err) {
    // Degrade gracefully: still return whatever the category fallback found.
    res.json({
      ok: false,
      error: err.message,
      cve: cveId,
      attack: categoryTechniques,
      exploitLinks: [
        `https://www.exploit-db.com/search?cve=${encodeURIComponent(cveId)}`,
      ],
    });
  }
});

// Classifies an IP as non-routable (private/loopback/link-local/reserved)
// before handing it to geoip-lite, which just returns null for these with
// no explanation -- indistinguishable, to the caller, from a public IP it
// genuinely has no data for. Most alert source/dest IPs in a typical
// eve.json are internal (RFC1918), so this is the common case, not an edge
// case.
function classifyNonRoutable(ip) {
  if (!ip) return null;

  if (ip.includes(":")) {
    const lower = ip.toLowerCase();
    if (lower === "::1") return "loopback";
    if (lower.startsWith("fe80")) return "link-local";
    if (/^f[cd][0-9a-f]{0,2}:/.test(lower)) return "private"; // fc00::/7 ULA
    return null;
  }

  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255))
    return null;
  const [a, b] = parts;

  if (ip === "0.0.0.0" || ip === "255.255.255.255") return "reserved";
  if (a === 0) return "reserved";
  if (a === 127) return "loopback";
  if (a === 10) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 100 && b >= 64 && b <= 127) return "private"; // CGNAT
  if (a === 169 && b === 254) return "link-local";
  if (a >= 224 && a <= 239) return "reserved"; // multicast

  return null;
}

app.get("/api/geoip", requireAuth, (req, res) => {
  const ip = req.query.ip;
  if (!ip) return res.json({ ok: false, error: "IP missing" });

  const nonRoutable = classifyNonRoutable(ip);
  if (nonRoutable) {
    return res.json({ ok: true, geo: null, reason: nonRoutable });
  }

  const geo = geoip.lookup(ip);
  if (!geo) {
    return res.json({ ok: true, geo: null, reason: "unresolved" });
  }

  // MaxMind's `area` is the accuracy radius in km for the returned lat/long.
  // A large value (commonly 1000 for cloud/CDN ranges, where the database
  // only actually knows the country) means the city/coordinates are a
  // fallback guess, not a real pinpoint -- surfacing it lets the UI avoid
  // rendering a fabricated-looking precise location.
  const lowConfidence = !geo.area || geo.area >= 1000;

  res.json({ ok: true, geo, reason: null, lowConfidence });
});

const VT_KEY = process.env.VT_KEY;

app.get("/api/vt-lookup", requireAuth, async (req, res) => {
  if (!VT_KEY)
    return res.json({ ok: false, error: "VT_KEY missing in .env file" });

  const hash = req.query.hash;
  const ip = req.query.ip;

  if (!hash && !ip) return res.json({ error: "Hash or IP required" });

  try {
    let url;
    if (ip) {
      url = `https://www.virustotal.com/api/v3/ip_addresses/${ip}`;
    } else {
      url = `https://www.virustotal.com/api/v3/files/${hash}`;
    }

    const out = await fetch(url, { headers: { "x-apikey": VT_KEY } });
    const json = await out.json();
    res.json(json);
  } catch (err) {
    res.json({ ok: false, error: err.message });
  }
});

app.get("/api/extract-pcap", requireAuth, (req, res) => {
  const { src, dest } = req.query;
  if (!src || !dest)
    return res.status(400).json({ error: "src and dest required" });

  const outFile = `/tmp/pcap_${src}_${dest}.pcap`;
  const cmd = `tcpdump -r capture.pcap -w ${outFile} "src ${src} and dst ${dest}"`;

  exec(cmd, (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.download(outFile);
  });
});

const PORT = 5000;
app.listen(PORT, () => {
  console.log(`\n🚀 Backend online at http://localhost:${PORT}`);
  console.log(`📁 Using EVE file: ${EVE_PATH}`);
  console.log(`📁 Using FAST log: ${FAST_LOG_PATH}`);
  console.log(`🔐 Risk scoring engine: ACTIVE`);
  console.log(`🔗 Event correlation: ENABLED`);
  console.log(`📊 Flow-aware deduplication: ENABLED`);
  console.log(`   ├─ flow mode: Each session tracked separately`);
  console.log(`   ├─ signature mode: Aggregate by attack type`);
  console.log(`   └─ hybrid mode: Balanced approach`);
  console.log(
    `🔐 Authentication: ${adminExists() ? "ENABLED (admin account set up)" : "ENABLED (no admin account yet — visit the app to create one)"}`
  );
  initAlertMonitor();
});
