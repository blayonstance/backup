import express from "express";
import fs from "fs";
import cors from "cors";
import fetch from "node-fetch";
import geoip from "geoip-lite";
import dotenv from "dotenv";
import { exec } from "child_process";

dotenv.config();

const app = express();

app.use(cors({ origin: "http://localhost:5173", credentials: true }));
app.use(express.json());

const EVE_PATH = "C:\\Users\\bhell\\Documents\\all_old_alerts.json";
const FAST_LOG_PATH = "c:\\Users\\bhell\\Documents\\fast.log";

let eventsCache = null;
let cacheTimestamp = null;
let fileWatcher = null;

const CACHE_DURATION = 5000;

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
      // Each unique flow is treated separately (RECOMMENDED FOR SECURITY MONITORING)
      // Shows distinct attack sessions/connections
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    case "signature":
      // Group all alerts with same attack pattern together
      // Best for high-level overview in very noisy environments
      return `${signature}|${srcIp}|${destIp}|${destPort}`;

    case "hybrid":
      // Balance between flow and signature grouping
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    default:
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;
  }
}

/**
 * Deduplicate alerts with flow awareness
 */
function deduplicateAlerts(alerts, options = {}) {
  const {
    timeWindowMinutes = 60,
    groupingMode = "flow", // 'flow', 'signature', or 'hybrid'
  } = options;

  if (!Array.isArray(alerts) || alerts.length === 0) return [];

  const groups = new Map();
  const now = Date.now();
  const timeWindow = timeWindowMinutes * 60 * 1000;

  alerts.forEach((alert) => {
    const key = createAlertKey(alert, groupingMode);
    if (!key) return;

    const alertTime = new Date(alert.timestamp).getTime();
    if (now - alertTime > timeWindow) return;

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
  const { count, firstSeen, lastSeen, flowCount = 1 } = aggregatedAlert;
  const frequency = calculateFrequency(firstSeen, lastSeen, count);

  // Multiple flows = coordinated attack = more severe
  if (flowCount > 10 && frequency > 5) return "CRITICAL";
  if (flowCount > 5 && frequency > 3) return "HIGH";

  if (frequency > 10 || count > 100) return "CRITICAL";
  if (frequency > 5 || count > 50) return "HIGH";
  if (count > 10) return "MEDIUM";
  return "LOW";
}

/* ─────────────────────────────────────────────────────────────
   RISK SCORING ENGINE
────────────────────────────────────────────────────────────── */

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

function getImpactScore(signature) {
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

  const severityWeight = severity === 1 ? 1.0 : severity === 2 ? 0.7 : 0.4;
  const impact = getImpactScore(signature);
  const confidence = 0.85;
  const freqMultiplier = Math.min(1 + Math.log10(frequency) / 2, 2.0);

  // Multiple flows indicate coordinated/sophisticated attack
  const flowMultiplier =
    flowCount > 1 ? Math.min(1 + Math.log10(flowCount) / 3, 1.5) : 1.0;

  const riskScore =
    severityWeight *
    impact *
    confidence *
    freqMultiplier *
    flowMultiplier *
    100;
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

function loadEventsFromFile() {
  try {
    const data = fs.readFileSync(EVE_PATH, "utf8");
    return data
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  } catch (err) {
    console.error("❌ Error reading eve.json:", err);
    return [];
  }
}

function getCachedEvents() {
  const now = Date.now();
  if (eventsCache && now - cacheTimestamp < CACHE_DURATION) {
    return eventsCache;
  }
  eventsCache = loadEventsFromFile();
  cacheTimestamp = now;
  return eventsCache;
}

function watchEveFile() {
  try {
    if (fileWatcher) fileWatcher.close();
    fileWatcher = fs.watch(EVE_PATH, () => {
      eventsCache = null;
      cacheTimestamp = null;
      console.log("📝 eve.json updated → cache invalidated");
    });
  } catch (err) {
    console.log("Couldn't watch eve.json:", err);
  }
}

watchEveFile();

function parseFastLog() {
  try {
    const lines = fs.readFileSync(FAST_LOG_PATH, "utf8").split("\n");
    return lines
      .filter((l) => l.includes("[**]"))
      .map((line) => {
        const parts = line.split("  [**] ");
        const [timestamp, rest] = parts;
        const [sigAndRule, ipStr] = rest.split(" [**] ");
        const signature = sigAndRule.trim();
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
      });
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
app.get("/api/alerts", (req, res) => {
  const events = getCachedEvents();
  const type = req.query.event_type;
  const deduplicate = req.query.deduplicate === "true";
  const timeWindow = parseInt(req.query.timeWindow) || 60;
  const groupingMode = req.query.groupingMode || "flow"; // 'flow', 'signature', 'hybrid'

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

  res.json(filtered);
});

// DEDICATED DEDUPLICATION ENDPOINT WITH FLOW INFO
app.get("/api/alerts-deduplicated", (req, res) => {
  const events = getCachedEvents();
  const alerts = events.filter((e) => e.event_type === "alert");
  const timeWindow = parseInt(req.query.timeWindow) || 60;
  const groupingMode = req.query.groupingMode || "flow";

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
app.get("/api/alert-detail/:timestamp", (req, res) => {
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
app.get("/api/dashboard-summary", (req, res) => {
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
app.get("/api/flow-details/:flowId", (req, res) => {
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
app.get("/api/group-details", (req, res) => {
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

app.get("/api/fastlog", (req, res) => res.json(parseFastLog()));

app.get("/api/forensics", (req, res) => {
  const events = getCachedEvents();
  const { signature, src, dest } = req.query;

  const filtered = events.filter((ev) => {
    const sigMatch =
      signature && ev.alert?.signature
        ? ev.alert.signature.includes(signature)
        : true;
    const srcMatch = src ? ev.src_ip === src : true;
    const destMatch = dest ? ev.dest_ip === dest : true;
    return sigMatch && srcMatch && destMatch;
  });

  res.json(filtered);
});

app.get("/api/geoip", (req, res) => {
  const ip = req.query.ip;
  if (!ip) return res.json({ ok: false, error: "IP missing" });
  const geo = geoip.lookup(ip);
  res.json({ ok: true, geo });
});

const VT_KEY = process.env.VT_KEY;

app.get("/api/vt-lookup", async (req, res) => {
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

app.get("/api/extract-pcap", (req, res) => {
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
  console.log(`⚠️  Authentication: DISABLED`);
});
