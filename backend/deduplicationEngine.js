/* ─────────────────────────────────────────────────────────────
   ⚠️ UNUSED — not imported by server.js or anywhere else.
   The logic that actually runs live is a separately maintained
   copy inline in server.js (createAlertKey/deduplicateAlerts near
   the top of that file), which has since diverged from this one:
   it tracks `allAlerts` per group (needed for the drill-down UI,
   missing here) and anchors its time-window cutoff to the latest
   alert timestamp in the dataset instead of `Date.now()` (this
   file's version would return zero groups against a historical
   eve.json, since every timestamp is far outside a `Date.now()`-
   relative window). Keeping this file for reference only - if you
   want to resurrect it, port server.js's fixes back into it first.
   ─────────────────────────────────────────────────────────────

   ALERT DEDUPLICATION & AGGREGATION ENGINE (FLOW-AWARE)

   This engine groups alerts intelligently based on network flows.
   Each unique flow (identified by flow_id) is treated separately
   to preserve visibility into distinct attack sessions.
   
   Benefits:
   - Reduces alert fatigue while preserving flow visibility
   - Shows attack frequency/intensity per flow
   - Makes patterns more visible
   - Distinguishes between single sustained attack vs multiple sessions
   - Industry-standard SOC approach
────────────────────────────────────────────────────────────── */

/**
 * Create a unique key for grouping similar alerts
 * @param {Object} event - The alert event
 * @param {string} groupingMode - 'flow' (default), 'signature', or 'hybrid'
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
      // Each unique flow is treated separately (RECOMMENDED)
      // Best for: Seeing distinct attack sessions/connections
      // Example: 3 separate TCP connections from same IP = 3 groups
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    case "signature":
      // Group all alerts with same attack pattern together
      // Best for: High-level overview, very noisy environments
      // Example: 100 alerts from same IP, same attack = 1 group
      return `${signature}|${srcIp}|${destIp}|${destPort}`;

    case "hybrid":
      // Group by flow within short time windows, but allow
      // multiple flows from same source to be tracked separately
      // This is handled by timeWindowMinutes in deduplicateAlerts
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;

    default:
      return `${signature}|${srcIp}|${destIp}|${destPort}|${flowId}`;
  }
}

/**
 * Deduplicate and aggregate alerts
 * Returns aggregated alerts with metadata about occurrences
 */
export function deduplicateAlerts(alerts, options = {}) {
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

    // Only consider alerts within the time window
    if (now - alertTime > timeWindow) return;

    if (!groups.has(key)) {
      groups.set(key, {
        // Keep the most recent alert as the representative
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
        flowId: alert.flow_id, // Track the flow ID
        uniqueFlowIds: new Set(), // Track all unique flows in this group
      });
    }

    const group = groups.get(key);
    group.count++;
    group.uniqueFlowIds.add(alert.flow_id);
    group.occurrences.push({
      timestamp: alert.timestamp,
      flow_id: alert.flow_id,
    });

    // Update first/last seen
    if (new Date(alert.timestamp) < new Date(group.firstSeen)) {
      group.firstSeen = alert.timestamp;
    }
    if (new Date(alert.timestamp) > new Date(group.lastSeen)) {
      group.lastSeen = alert.timestamp;
      group.representativeAlert = alert; // Use most recent as representative
    }
  });

  // Convert map to array and convert Set to array for serialization
  const result = Array.from(groups.values()).map((group) => ({
    ...group,
    uniqueFlowIds: Array.from(group.uniqueFlowIds),
    flowCount: group.uniqueFlowIds.size,
  }));

  // Sort by count (most frequent first)
  return result.sort((a, b) => b.count - a.count);
}

/**
 * Calculate attack frequency (events per minute)
 */
export function calculateFrequency(firstSeen, lastSeen, count) {
  const duration = (new Date(lastSeen) - new Date(firstSeen)) / 1000 / 60; // minutes

  if (duration < 0.1) return count; // Less than 6 seconds, just return count

  return (count / duration).toFixed(2);
}

/**
 * Determine if an alert pattern is "sustained" or "burst"
 */
export function getAttackPattern(firstSeen, lastSeen, count) {
  const durationMinutes =
    (new Date(lastSeen) - new Date(firstSeen)) / 1000 / 60;

  if (count === 1) return "single";
  if (durationMinutes < 1) return "burst"; // Multiple events in < 1 minute
  if (durationMinutes > 5) return "sustained"; // Spread over > 5 minutes
  return "repeated";
}

/**
 * Get severity based on frequency and pattern
 */
export function getEnhancedSeverity(aggregatedAlert) {
  const { count, firstSeen, lastSeen, flowCount = 1 } = aggregatedAlert;
  const frequency = parseFloat(calculateFrequency(firstSeen, lastSeen, count));
  const pattern = getAttackPattern(firstSeen, lastSeen, count);

  // Multiple flows from same source = coordinated attack = more severe
  if (flowCount > 10 && frequency > 5) return "CRITICAL";
  if (flowCount > 5 && frequency > 3) return "HIGH";

  // High frequency attacks are more severe
  if (frequency > 10 || count > 100) return "CRITICAL";
  if (frequency > 5 || count > 50) return "HIGH";
  if (count > 10) return "MEDIUM";
  return "LOW";
}

/**
 * Format aggregated alert for display
 */
export function formatAggregatedAlert(aggregatedAlert) {
  const frequency = calculateFrequency(
    aggregatedAlert.firstSeen,
    aggregatedAlert.lastSeen,
    aggregatedAlert.count
  );

  const pattern = getAttackPattern(
    aggregatedAlert.firstSeen,
    aggregatedAlert.lastSeen,
    aggregatedAlert.count
  );

  const duration = (
    (new Date(aggregatedAlert.lastSeen) - new Date(aggregatedAlert.firstSeen)) /
    1000 /
    60
  ).toFixed(1);

  return {
    ...aggregatedAlert,
    frequency: `${frequency} events/min`,
    pattern,
    duration: `${duration} minutes`,
    enhancedSeverity: getEnhancedSeverity(aggregatedAlert),
    flowInfo:
      aggregatedAlert.flowCount > 1
        ? `${aggregatedAlert.flowCount} unique flows/sessions`
        : "Single flow",
  };
}

/**
 * Main function to process alerts for UI display
 */
export function processAlertsForDisplay(rawAlerts, options = {}) {
  const {
    enableDeduplication = true,
    timeWindowMinutes = 60,
    groupingMode = "flow", // 'flow', 'signature', or 'hybrid'
    sortBy = "count", // 'count', 'time', 'severity', 'flows'
  } = options;

  if (!enableDeduplication) {
    return rawAlerts.map((alert) => ({
      representativeAlert: alert,
      count: 1,
      flowCount: 1,
      firstSeen: alert.timestamp,
      lastSeen: alert.timestamp,
      occurrences: [{ timestamp: alert.timestamp, flow_id: alert.flow_id }],
      sourceIp: alert.src_ip,
      destIp: alert.dest_ip,
      signature: alert.alert?.signature,
      flowId: alert.flow_id,
      uniqueFlowIds: [alert.flow_id],
    }));
  }

  const deduplicated = deduplicateAlerts(rawAlerts, {
    timeWindowMinutes,
    groupingMode,
  });
  const formatted = deduplicated.map(formatAggregatedAlert);

  // Sort based on option
  if (sortBy === "time") {
    formatted.sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen));
  } else if (sortBy === "severity") {
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    formatted.sort(
      (a, b) =>
        severityOrder[a.enhancedSeverity] - severityOrder[b.enhancedSeverity]
    );
  } else if (sortBy === "flows") {
    formatted.sort((a, b) => b.flowCount - a.flowCount);
  }
  // Default is already sorted by count

  return formatted;
}

/**
 * Get statistics about alert deduplication
 */
export function getDeduplicationStats(rawAlerts, deduplicatedAlerts) {
  const reductionPercentage = (
    ((rawAlerts.length - deduplicatedAlerts.length) / rawAlerts.length) *
    100
  ).toFixed(1);

  const topRepeater = deduplicatedAlerts[0];

  // Calculate total unique flows
  const totalUniqueFlows = deduplicatedAlerts.reduce(
    (sum, alert) => sum + (alert.flowCount || 1),
    0
  );

  return {
    originalCount: rawAlerts.length,
    deduplicatedCount: deduplicatedAlerts.length,
    reductionPercentage,
    alertsRemoved: rawAlerts.length - deduplicatedAlerts.length,
    totalUniqueFlows,
    topRepeater: topRepeater
      ? {
          signature: topRepeater.signature,
          sourceIp: topRepeater.sourceIp,
          count: topRepeater.count,
          flowCount: topRepeater.flowCount,
        }
      : null,
  };
}

/**
 * Group alerts by attack campaign (same source, same attack type, close in time)
 * This provides a higher-level view for coordinated attacks
 */
export function identifyAttackCampaigns(alerts, options = {}) {
  const { timeWindowMinutes = 30, minFlowsForCampaign = 3 } = options;

  const campaigns = new Map();
  const timeWindow = timeWindowMinutes * 60 * 1000;
  const now = Date.now();

  alerts.forEach((alert) => {
    const alertTime = new Date(alert.timestamp).getTime();
    if (now - alertTime > timeWindow) return;

    // Campaign key: source IP + signature (ignoring dest IP/port/flow)
    const campaignKey = `${alert.src_ip}|${alert.alert?.signature}`;

    if (!campaigns.has(campaignKey)) {
      campaigns.set(campaignKey, {
        sourceIp: alert.src_ip,
        signature: alert.alert?.signature,
        flows: new Set(),
        targets: new Set(),
        ports: new Set(),
        firstSeen: alert.timestamp,
        lastSeen: alert.timestamp,
        alertCount: 0,
      });
    }

    const campaign = campaigns.get(campaignKey);
    campaign.flows.add(alert.flow_id);
    campaign.targets.add(alert.dest_ip);
    campaign.ports.add(alert.dest_port);
    campaign.alertCount++;

    if (new Date(alert.timestamp) < new Date(campaign.firstSeen)) {
      campaign.firstSeen = alert.timestamp;
    }
    if (new Date(alert.timestamp) > new Date(campaign.lastSeen)) {
      campaign.lastSeen = alert.timestamp;
    }
  });

  // Filter and format campaigns
  return Array.from(campaigns.values())
    .filter((c) => c.flows.size >= minFlowsForCampaign)
    .map((c) => ({
      ...c,
      flows: Array.from(c.flows),
      targets: Array.from(c.targets),
      ports: Array.from(c.ports),
      flowCount: c.flows.length,
      targetCount: c.targets.length,
      portCount: c.ports.length,
      isCampaign: c.flows.length >= minFlowsForCampaign,
    }))
    .sort((a, b) => b.flowCount - a.flowCount);
}
