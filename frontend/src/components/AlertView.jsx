import React, { useMemo, useState, useEffect } from "react";
import { useLocation } from "react-router-dom";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  LineChart,
  Line,
  Legend,
} from "recharts";
import { Repeat, ChevronDown, ChevronRight, Eye } from "lucide-react";
import {
  STATUS_COLORS_LIGHT,
  STATUS_COLORS_DARK,
  STATUS_ICON,
  calculateRiskScore,
  getRiskLevel,
} from "./lib/severity";
import { fetchAlertsPage, fetchDeduplicatedAlerts } from "./lib/api";
import ForensicsDetails from "./ForensicsDetails";
import { CATEGORY_GROUPS, OTHER_GROUP, getCategoryGroup } from "./lib/categoryLabels";

// Fixed categorical order — never reassigned by rank, see dataviz palette.
const PIE_COLORS_LIGHT = [
  "#2a78d6",
  "#1baf7a",
  "#eda100",
  "#008300",
  "#4a3aa7",
  "#e34948",
  "#e87ba4",
  "#eb6834",
];
const PIE_COLORS_DARK = [
  "#3987e5",
  "#199e70",
  "#c98500",
  "#008300",
  "#9085e9",
  "#e66767",
  "#d55181",
  "#d95926",
];

function getSeverity(event) {
  if (!event || event.event_type !== "alert") return "other";
  const sig = event.alert?.signature?.toLowerCase() || "";
  const severity = event.alert?.severity ?? 3;

  if (severity === 1 || sig.includes("trojan") || sig.includes("malware"))
    return "alert";
  if (severity === 2 || sig.includes("suspicious") || sig.includes("bad"))
    return "critical";
  if (severity === 3) return "warning";
  return "notice";
}

// Suricata already classifies every alert via alert.category (its rule
// classtype description, e.g. "Attempted Administrator Privilege Gain",
// "Generic Protocol Command Decode") -- this used to instead guess a
// category by keyword-matching the free-text signature string against a
// fixed list ("trojan", "scan", "misc", ...) that didn't match this
// ruleset's actual naming (ET/SURICATA-prefixed signatures), so ~99.9% of
// alerts fell through to the same meaningless default bucket regardless of
// what they actually were. getCategoryGroup maps Suricata's full standard
// category vocabulary onto a small set of fixed, SOC-friendly groups (see
// lib/categoryLabels.js) so the chart stays readable as more categories show
// up, and each group keeps the same color whether or not it's on screen.
function categorizeAlert(event) {
  if (!event || event.event_type !== "alert") return OTHER_GROUP;
  return getCategoryGroup(event.alert?.category);
}

// Same ordering ForensicsDetails uses to compare the CVE's independent
// CVSS rating against the row's detection-derived risk level. The chip
// only shows when the CVE outranks the detection -- and it's framed as
// "vulnerable service found" (a discovery), never as a scoring mismatch.
const SEVERITY_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

function cveOutranksDetection(cveIntel, riskLevel) {
  const cveRank = SEVERITY_RANK[cveIntel?.severity];
  const detectionRank = SEVERITY_RANK[riskLevel];
  return (
    cveRank !== undefined && detectionRank !== undefined && cveRank > detectionRank
  );
}

// Builds a stable identifier for an alert row so we can re-find and
// highlight it after returning from the forensics detail page.
function getAlertKey(item) {
  const alert = item.representativeAlert || item;
  const signature = alert.alert?.signature || item.signature || "";
  const src = alert.src_ip || item.sourceIp || "";
  const dest = alert.dest_ip || item.destIp || "";
  const time = alert.timestamp || item.firstSeen || "";
  return `${signature}|${src}|${dest}|${time}`;
}

export default function AlertsView({ events = [], loading, dark = false }) {
  const PIE_COLORS = dark ? PIE_COLORS_DARK : PIE_COLORS_LIGHT;
  const STATUS_COLORS = dark ? STATUS_COLORS_DARK : STATUS_COLORS_LIGHT;
  // Fixed group -> color slot, independent of what's actually on screen --
  // color follows the category identity, never its rank in the current
  // view, so toggling dedup or filters can't repaint a survivor's color.
  const CATEGORY_GROUP_COLOR = {
    ...Object.fromEntries(CATEGORY_GROUPS.map((g, i) => [g, PIE_COLORS[i]])),
    [OTHER_GROUP]: "#898781", // muted/axis token -- "Other" isn't a themed identity
  };

  const location = useLocation();

  const [activeView, setActiveView] = useState(
    location.state?.activeView || "overview"
  );
  const [deduplicationEnabled, setDeduplicationEnabled] = useState(true);
  // "signature" collapses every occurrence of the same alert from the same
  // source to the same destination into one row - correct default for
  // floods/repeated attempts, since each packet/attempt often opens its own
  // flow_id and would otherwise barely get deduplicated under "flow" mode.
  const [groupingMode, setGroupingMode] = useState("signature");
  const [deduplicatedData, setDeduplicatedData] = useState(null);
  // Holds the current page's raw (non-deduplicated) alerts, fetched directly
  // from the server per page rather than sliced client-side out of an
  // already-fully-loaded array -- deduplicated groups are few enough to page
  // through client-side safely, but raw alerts are not (see
  // docs/alerts-oom-blank-screen-todo.md).
  const [rawPageData, setRawPageData] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  // Query string for the forensics slide-over. Opening detail no longer
  // navigates away from /alerts, so the table's page/scroll/filter state
  // survives for free (the highlight-on-return machinery still handles the
  // routed /forensics deep-link case).
  const [forensicsQuery, setForensicsQuery] = useState(null);
  const [expandedRows, setExpandedRows] = useState(new Set()); // ✨ NEW: track expanded rows
  const [page, setPage] = useState(location.state?.page || 1);
  const [highlightKey, setHighlightKey] = useState(
    location.state?.highlightKey || null
  );
  const itemsPerPage = 20;

  // Fade the highlight out after returning from the forensics page, and
  // scroll the previously-clicked row into view.
  useEffect(() => {
    if (!highlightKey) return;
    const el = document.querySelector(
      `[data-alert-key="${CSS.escape(highlightKey)}"]`
    );
    if (el) el.scrollIntoView({ behavior: "smooth", block: "center" });

    const t = setTimeout(() => setHighlightKey(null), 2500);
    return () => clearTimeout(t);
    // Re-run once deduplicated data arrives, since the row may not exist yet.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [highlightKey, deduplicatedData]);

  const alerts = events.filter((e) => e.event_type === "alert");

  // Fetch deduplicated alerts from backend with grouping mode. Uses the
  // api.js helper (not a bare fetch) because it sends credentials: "include"
  // -- a bare fetch here used to omit the session cookie, so every call got
  // silently 401'd after login shipped, and severityCounts.forEach() below
  // threw on the resulting {error: ...} shape with no error boundary to
  // catch it. That's what was actually causing the blank screen.
  useEffect(() => {
    if (deduplicationEnabled && alerts.length > 0) {
      fetchDeduplicatedAlerts({ timeWindow: 60, groupingMode })
        .then((data) => {
          if (data) setDeduplicatedData(data);
        })
        .catch(console.error);
    }
  }, [deduplicationEnabled, groupingMode, alerts.length]);

  // Messages tab, deduplication OFF: fetch just this page of raw alerts
  // straight from the server (most-recent-first) instead of loading
  // everything up front and slicing it client-side. Clicking Next/a page
  // number triggers a fresh request for that batch.
  useEffect(() => {
    if (deduplicationEnabled) return;
    let cancelled = false;
    fetchAlertsPage({ page, pageSize: itemsPerPage }).then((data) => {
      if (!cancelled) setRawPageData(data);
    });
    return () => {
      cancelled = true;
    };
  }, [deduplicationEnabled, page]);

  const displayAlerts =
    deduplicationEnabled && deduplicatedData ? deduplicatedData.alerts : alerts;

  // ✨ NEW: Toggle row expansion
  const toggleRow = (index) => {
    const newExpanded = new Set(expandedRows);
    if (newExpanded.has(index)) {
      newExpanded.delete(index);
    } else {
      newExpanded.add(index);
    }
    setExpandedRows(newExpanded);
  };

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

    if (deduplicationEnabled && deduplicatedData) {
      deduplicatedData.alerts.forEach((a) => {
        counts[a.enhancedSeverity]++;
      });
    } else {
      alerts.forEach((a) => {
        const score = calculateRiskScore(a);
        const level = getRiskLevel(score);
        counts[level]++;
      });
    }
    return counts;
  }, [alerts, deduplicationEnabled, deduplicatedData]);

  const timeBuckets = useMemo(() => {
    const buckets = {};
    const dataSource =
      deduplicationEnabled && deduplicatedData
        ? deduplicatedData.alerts.map((a) => a.representativeAlert)
        : alerts;

    dataSource.forEach((a) => {
      const time = new Date(a.timestamp || Date.now());
      const bucketMs =
        Math.floor(time.getTime() / (5 * 60 * 1000)) * (5 * 60 * 1000);

      if (!buckets[bucketMs]) {
        buckets[bucketMs] = {
          bucketMs,
          // Label only -- date-less by design, so it must never be used as
          // the bucket's identity/sort key (see bucketMs below).
          time: new Date(bucketMs).toLocaleTimeString("en-US", {
            hour: "2-digit",
            minute: "2-digit",
          }),
          CRITICAL: 0,
          HIGH: 0,
          MEDIUM: 0,
          LOW: 0,
        };
      }

      const score = calculateRiskScore(a);
      const level = getRiskLevel(score);
      buckets[bucketMs][level]++;
    });

    // Sort chronologically -- dataSource isn't reliably time-ordered
    // (deduplicated groups arrive sorted by occurrence count, not time), so
    // relying on object insertion order drew a scrambled, backtracking
    // timeline whenever dedup was on. Show every bucket in the loaded data
    // rather than capping to a fixed recent window -- a hardcoded "last 20"
    // cutoff silently hid older bursts (e.g. a single spike of CRITICAL
    // alerts) whenever they fell outside that window, even though nothing
    // newer arrived to replace them.
    return Object.values(buckets).sort((a, b) => a.bucketMs - b.bucketMs);
  }, [alerts, deduplicationEnabled, deduplicatedData]);

  const categoryData = useMemo(() => {
    const dataSource =
      deduplicationEnabled && deduplicatedData
        ? deduplicatedData.alerts.map((a) => a.representativeAlert)
        : alerts;

    return Object.entries(
      dataSource.reduce((acc, a) => {
        const c = categorizeAlert(a);
        acc[c] = (acc[c] || 0) + 1;
        return acc;
      }, {})
    )
      .map(([name, value]) => ({ name, value }))
      // Display order only -- color is looked up by name (CATEGORY_GROUP_COLOR),
      // never by position, so re-sorting here can't repaint any slice's color.
      .sort((a, b) => b.value - a.value);
  }, [alerts, deduplicationEnabled, deduplicatedData]);

  const categoryTotal = useMemo(
    () => categoryData.reduce((sum, c) => sum + c.value, 0),
    [categoryData]
  );

  const topSources = useMemo(() => {
    const dataSource =
      deduplicationEnabled && deduplicatedData
        ? deduplicatedData.alerts
        : alerts;

    return Object.entries(
      dataSource.reduce((acc, a) => {
        const ip = a.sourceIp || a.src_ip;
        const count = a.count || 1;
        acc[ip] = (acc[ip] || 0) + count;
        return acc;
      }, {})
    )
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }, [alerts, deduplicationEnabled, deduplicatedData]);

  // Deduplicated groups are already a small, fully-loaded array -- paginate
  // it client-side. Raw alerts are paged server-side (rawPageData), one
  // request per page, so the browser never holds more than one page's worth
  // at a time.
  const totalCount = deduplicationEnabled
    ? displayAlerts.length
    : rawPageData?.total ?? 0;
  const totalPages = deduplicationEnabled
    ? Math.max(1, Math.ceil(displayAlerts.length / itemsPerPage))
    : rawPageData?.totalPages ?? 1;
  const paginated = deduplicationEnabled
    ? displayAlerts.slice((page - 1) * itemsPerPage, page * itemsPerPage)
    : rawPageData?.alerts ?? [];

  const recentTimeline = displayAlerts.slice(-10).reverse();

  const handleForensicsNavigation = (alert) => {
    const actualAlert = alert.representativeAlert || alert;
    const signature = encodeURIComponent(actualAlert.alert?.signature || "");
    const src = encodeURIComponent(actualAlert.src_ip || "");
    const dest = encodeURIComponent(actualAlert.dest_ip || "");
    const flowId = actualAlert.flow_id
      ? `&flow_id=${encodeURIComponent(actualAlert.flow_id)}`
      : "";
    const timestamp = actualAlert.timestamp
      ? `&timestamp=${encodeURIComponent(actualAlert.timestamp)}`
      : "";
    setForensicsQuery(
      `?signature=${signature}&src=${src}&dest=${dest}${flowId}${timestamp}`
    );
  };

  // Escape closes the forensics drawer.
  useEffect(() => {
    if (!forensicsQuery) return;
    const onKey = (e) => {
      if (e.key === "Escape") setForensicsQuery(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [forensicsQuery]);

  return (
    <div className="min-h-screen">
      {/* Toolbar */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg mb-6">
        <div className="px-5 py-3 flex flex-wrap justify-between items-center gap-3">
          <div className="flex gap-1">
            {["overview", "messages"].map((view) => (
              <button
                key={view}
                onClick={() => setActiveView(view)}
                className={`px-3 py-1.5 text-sm font-medium rounded-md transition-colors ${
                  activeView === view
                    ? "bg-[var(--accent)]/10 text-[var(--accent)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg)]"
                }`}
              >
                {view.charAt(0).toUpperCase() + view.slice(1)}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-3">
            <div className="flex bg-[var(--bg)] border border-[var(--border)] rounded-md p-0.5 gap-0.5">
              {[
                {
                  on: true,
                  label: `Grouped${
                    deduplicatedData ? ` · ${deduplicatedData.deduplicatedCount}` : ""
                  }`,
                },
                {
                  on: false,
                  label: `Raw${
                    deduplicatedData?.originalCount ?? rawPageData?.total
                      ? ` · ${(
                          deduplicatedData?.originalCount ?? rawPageData?.total
                        ).toLocaleString()}`
                      : ""
                  }`,
                },
              ].map(({ on, label }) => (
                <button
                  key={label}
                  onClick={() => {
                    setDeduplicationEnabled(on);
                    setPage(1);
                  }}
                  className={`px-3 py-1 text-xs font-semibold rounded transition font-mono-data ${
                    deduplicationEnabled === on
                      ? "bg-[var(--card)] text-[var(--text)] shadow-sm"
                      : "text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {deduplicationEnabled && (
              <select
                value={groupingMode}
                onChange={(e) => setGroupingMode(e.target.value)}
                className="px-2 py-1.5 text-sm border border-[var(--border)] rounded-md bg-[var(--card)] text-[var(--text)]"
              >
                <option value="signature">Signature Mode (Aggregate) — Recommended</option>
                <option value="flow">Flow Mode (Each session)</option>
              </select>
            )}
          </div>
        </div>

        {/* Deduplication stats */}
        {deduplicationEnabled && deduplicatedData && (
          <div className="px-5 pb-3 flex flex-wrap gap-2 text-xs">
            <div className="px-2.5 py-1 rounded-full bg-[var(--bg)] text-[var(--text-secondary)] font-medium">
              Original: {deduplicatedData.originalCount}
            </div>
            <div className="px-2.5 py-1 rounded-full bg-[var(--status-good)]/10 text-[var(--status-good)] font-medium">
              Deduplicated: {deduplicatedData.deduplicatedCount}
            </div>
            <div className="px-2.5 py-1 rounded-full bg-[var(--accent)]/10 text-[var(--accent)] font-medium">
              {deduplicatedData.reductionPercentage}% reduction
            </div>
            {deduplicatedData.totalUniqueFlows && (
              <div className="px-2.5 py-1 rounded-full bg-[var(--bg)] text-[var(--text-secondary)] font-medium">
                {deduplicatedData.totalUniqueFlows} unique flows
              </div>
            )}
          </div>
        )}
      </div>

      <div className="pb-12">
        {/* OVERVIEW TAB */}
        {activeView === "overview" && (
          <>
            {/* Severity Distribution */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
              {Object.entries(severityCounts).map(([level, count]) => {
                const color = STATUS_COLORS[level];
                const Icon = STATUS_ICON[level];
                return (
                  <div
                    key={level}
                    className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4"
                  >
                    <div className="flex items-center justify-between mb-1">
                      <div className="text-[10px] font-semibold tracking-[0.12em] text-[var(--text-muted)] uppercase font-mono-data">
                        {level}
                      </div>
                      <Icon className="w-4 h-4" style={{ color }} />
                    </div>
                    <div
                      className="text-3xl font-semibold font-mono-data"
                      style={{ color }}
                    >
                      {count}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Charts Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              {/* Timeline Chart */}
              <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5">
                <h3 className="text-sm font-semibold text-[var(--text)] mb-4">
                  Alert Timeline
                </h3>
                <ResponsiveContainer width="100%" height={250}>
                  <LineChart data={timeBuckets}>
                    <XAxis dataKey="time" stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                    <YAxis stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                    <Tooltip />
                    <Legend />
                    <Line
                      type="monotone"
                      dataKey="CRITICAL"
                      stroke={STATUS_COLORS.CRITICAL}
                      strokeWidth={2}
                    />
                    <Line
                      type="monotone"
                      dataKey="HIGH"
                      stroke={STATUS_COLORS.HIGH}
                      strokeWidth={2}
                    />
                    <Line
                      type="monotone"
                      dataKey="MEDIUM"
                      stroke={STATUS_COLORS.MEDIUM}
                      strokeWidth={2}
                    />
                    <Line
                      type="monotone"
                      dataKey="LOW"
                      stroke={STATUS_COLORS.LOW}
                      strokeWidth={2}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              {/* Category Distribution -- labeled bars, not a pie: with the
                  real data's skew (e.g. 2,777 vs 3) pie slices become
                  invisible slivers, while bars with direct counts stay
                  readable at any ratio. Widths are relative to the largest
                  category; a min-width keeps tiny categories visible. */}
              <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5">
                <div className="flex items-baseline justify-between mb-4">
                  <h3 className="text-sm font-semibold text-[var(--text)]">
                    Alert Categories
                  </h3>
                  <span className="text-xs text-[var(--text-muted)] font-mono-data">
                    {categoryTotal.toLocaleString()}{" "}
                    {deduplicationEnabled ? "groups" : "alerts"}
                  </span>
                </div>
                <div className="space-y-3">
                  {categoryData.map(({ name, value }) => {
                    const color =
                      CATEGORY_GROUP_COLOR[name] ||
                      CATEGORY_GROUP_COLOR[OTHER_GROUP];
                    const pct = categoryData[0]?.value
                      ? (value / categoryData[0].value) * 100
                      : 0;
                    return (
                      <div key={name}>
                        <div className="flex justify-between items-baseline gap-2 mb-1">
                          <span className="text-xs text-[var(--text-secondary)] truncate">
                            {name}
                          </span>
                          <span className="text-xs font-semibold font-mono-data text-[var(--text)]">
                            {value.toLocaleString()}
                          </span>
                        </div>
                        <div className="h-2 rounded bg-[var(--bg)] overflow-hidden">
                          <div
                            className="h-full rounded"
                            style={{
                              width: `max(${pct}%, 3px)`,
                              backgroundColor: color,
                            }}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {categoryData.length === 0 && (
                    <div className="text-sm text-[var(--text-muted)] py-6 text-center">
                      No alerts loaded.
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Top Sources */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5 mb-6">
              <h3 className="text-sm font-semibold text-[var(--text)] mb-4">
                Top Attack Sources
              </h3>
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={topSources}>
                  <XAxis dataKey="ip" stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                  <YAxis stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                  <Tooltip />
                  <Bar
                    dataKey="count"
                    fill={dark ? "#3987e5" : "#2a78d6"}
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Recent Timeline */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg p-5">
              <h3 className="text-sm font-semibold text-[var(--text)] mb-4">
                Recent Activity
              </h3>
              <div className="space-y-3">
                {recentTimeline.map((item, i) => {
                  const alert = item.representativeAlert || item;
                  const count = item.count || 1;
                  const flowCount = item.flowCount || 1;
                  const riskScore = calculateRiskScore(alert);
                  const riskLevel = getRiskLevel(riskScore);
                  const rowKey = getAlertKey(item);
                  const isHighlighted = highlightKey === rowKey;

                  return (
                    <div
                      key={i}
                      data-alert-key={rowKey}
                      className={`flex items-center gap-4 p-3 rounded-lg hover:brightness-95 dark:hover:brightness-125 cursor-pointer transition-colors duration-500 ${
                        isHighlighted
                          ? "bg-[var(--accent)]/20 ring-2 ring-[var(--accent)]"
                          : "bg-[var(--bg)]"
                      }`}
                      onClick={() => handleForensicsNavigation(item)}
                    >
                      <div
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: STATUS_COLORS[riskLevel] }}
                      />
                      <div className="flex-1 min-w-0">
                        <div className="text-sm font-medium text-[var(--text)] truncate">
                          {alert.alert?.signature || item.signature}
                        </div>
                        <div className="text-xs text-[var(--text-muted)] font-mono-data">
                          {alert.src_ip || item.sourceIp} →{" "}
                          {alert.dest_ip || item.destIp}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {count > 1 && (
                          <span className="bg-[var(--accent)]/10 text-[var(--accent)] px-2 py-1 rounded text-xs font-semibold flex items-center gap-1">
                            <Repeat className="w-3 h-3" />
                            {count}x
                          </span>
                        )}
                        {flowCount > 1 && (
                          <span className="bg-[var(--text-muted)]/10 text-[var(--text-secondary)] px-2 py-1 rounded text-xs font-semibold">
                            {flowCount} flows
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--text-muted)] font-mono-data">
                        {new Date(alert.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {/* MESSAGES TAB - Enhanced with Drill-Down */}
        {activeView === "messages" && (
          <>
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg mb-6 p-5">
              <div className="text-4xl font-semibold font-mono-data text-[var(--text)] mb-4">
                {totalCount}{" "}
                <span className="text-lg font-medium text-[var(--text-muted)]">
                  {deduplicationEnabled ? "Unique" : "Total"} Alerts
                </span>
              </div>

              <ResponsiveContainer width="100%" height={200}>
                <LineChart data={timeBuckets}>
                  <XAxis dataKey="time" stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                  <YAxis stroke={dark ? "#79839b" : "#7a8296"} fontSize={12} />
                  <Tooltip />
                  <Legend />
                  <Line
                    type="monotone"
                    dataKey="CRITICAL"
                    stroke={STATUS_COLORS.CRITICAL}
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="HIGH"
                    stroke={STATUS_COLORS.HIGH}
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="MEDIUM"
                    stroke={STATUS_COLORS.MEDIUM}
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="LOW"
                    stroke={STATUS_COLORS.LOW}
                    strokeWidth={2}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>

            {/* Alert Table with Drill-Down */}
            <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg overflow-hidden">
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-[var(--border)]">
                  <thead className="bg-[var(--bg)]">
                    <tr>
                      <th className="w-1 p-0"></th>
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)] w-8"></th>
                      )}
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                          Count
                        </th>
                      )}
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                          Flows
                        </th>
                      )}
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                        Time
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                        Severity
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                        Signature
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                        Src IP
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-[var(--text-muted)]">
                        Dst IP
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {paginated.map((item, i) => {
                      const actualIndex = (page - 1) * itemsPerPage + i;
                      const isExpanded = expandedRows.has(actualIndex);
                      const alert = item.representativeAlert || item;
                      const count = item.count || 1;
                      const flowCount = item.flowCount || 1;
                      const allAlerts = item.allAlerts || [];
                      const riskScore = calculateRiskScore(alert);
                      const riskLevel = getRiskLevel(riskScore);
                      const rowKey = getAlertKey(item);
                      const isHighlighted = highlightKey === rowKey;

                      return (
                        <React.Fragment key={i}>
                          {/* Main Row */}
                          <tr
                            data-alert-key={rowKey}
                            className={`transition-colors duration-500 ${
                              isHighlighted
                                ? "bg-[var(--accent)]/20 ring-2 ring-inset ring-[var(--accent)]"
                                : "hover:bg-[var(--bg)]"
                            }`}
                          >
                            {/* Severity stripe -- row state readable at a
                                glance without parsing the pill text */}
                            <td
                              className="w-1 p-0"
                              style={{
                                backgroundColor: STATUS_COLORS[riskLevel],
                              }}
                            ></td>
                            {/* Expand/Collapse Button */}
                            {deduplicationEnabled && (
                              <td className="px-4 py-3">
                                {count > 1 && (
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      toggleRow(actualIndex);
                                    }}
                                    className="text-[var(--text-muted)] hover:text-[var(--text)]"
                                  >
                                    {isExpanded ? (
                                      <ChevronDown className="w-4 h-4" />
                                    ) : (
                                      <ChevronRight className="w-4 h-4" />
                                    )}
                                  </button>
                                )}
                              </td>
                            )}

                            {/* Count Badge */}
                            {deduplicationEnabled && (
                              <td className="px-4 py-3">
                                {count > 1 ? (
                                  <span className="bg-[var(--accent)]/10 text-[var(--accent)] px-2 py-1 rounded text-xs font-semibold flex items-center gap-1 w-fit">
                                    <Repeat className="w-3 h-3" />
                                    {count}x
                                  </span>
                                ) : (
                                  <span className="text-[var(--text-muted)] text-xs">
                                    1
                                  </span>
                                )}
                              </td>
                            )}

                            {/* Flow Count Badge */}
                            {deduplicationEnabled && (
                              <td className="px-4 py-3">
                                {flowCount > 1 ? (
                                  <span className="bg-[var(--text-muted)]/10 text-[var(--text-secondary)] px-2 py-1 rounded text-xs font-semibold">
                                    {flowCount}
                                  </span>
                                ) : (
                                  <span className="text-[var(--text-muted)] text-xs">
                                    1
                                  </span>
                                )}
                              </td>
                            )}

                            <td className="px-4 py-3 text-sm text-[var(--text-secondary)] font-mono-data">
                              {new Date(alert.timestamp).toLocaleString()}
                            </td>
                            <td className="px-4 py-3">
                              <span className="inline-flex items-center gap-1.5">
                                <span
                                  className="text-sm font-semibold font-mono-data"
                                  style={{ color: STATUS_COLORS[riskLevel] }}
                                >
                                  {riskScore}
                                </span>
                                <span
                                  className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold tracking-wide"
                                  style={{
                                    color: STATUS_COLORS[riskLevel],
                                    backgroundColor: `${STATUS_COLORS[riskLevel]}1a`,
                                  }}
                                >
                                  {riskLevel}
                                </span>
                              </span>
                            </td>
                            <td
                              className="px-4 py-3 text-sm text-[var(--text-secondary)] cursor-pointer hover:text-[var(--accent)]"
                              onClick={() => handleForensicsNavigation(item)}
                            >
                              {alert.alert?.signature ||
                                item.signature ||
                                "N/A"}
                              {cveOutranksDetection(item.cveIntel, riskLevel) && (
                                <span
                                  className="ml-2 inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold font-mono-data whitespace-nowrap align-middle"
                                  style={{
                                    color: "var(--status-warning)",
                                    backgroundColor:
                                      "color-mix(in srgb, var(--status-warning) 13%, transparent)",
                                  }}
                                  title={`${item.cveIntel.cve}: this rule detected a service carrying a vulnerability independently rated CVSS ${item.cveIntel.score ?? "?"} ${item.cveIntel.severity} — the row's ${riskLevel} level reflects the passive detection, not the CVE`}
                                >
                                  CVE {item.cveIntel.score ?? ""}{" "}
                                  {item.cveIntel.severity}
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-3 text-sm font-mono text-[var(--text-secondary)]">
                              {alert.src_ip || item.sourceIp || "N/A"}
                            </td>
                            <td className="px-4 py-3 text-sm font-mono text-[var(--text-secondary)]">
                              {alert.dest_ip || item.destIp || "N/A"}
                            </td>
                          </tr>

                          {/* ✨ NEW: Expanded Row - Drill-Down Table */}
                          {isExpanded && allAlerts.length > 0 && (
                            <tr>
                              <td
                                colSpan="9"
                                className="px-4 py-4 bg-[var(--bg)]"
                              >
                                <div className="ml-8">
                                  <div className="mb-3 flex items-center justify-between">
                                    <h4 className="font-semibold text-[var(--text)]">
                                      Individual Alerts ({allAlerts.length}{" "}
                                      total)
                                    </h4>
                                    <span className="text-sm text-[var(--text-muted)] font-mono-data">
                                      First:{" "}
                                      {new Date(
                                        item.firstSeen
                                      ).toLocaleString()}{" "}
                                      → Last:{" "}
                                      {new Date(item.lastSeen).toLocaleString()}
                                    </span>
                                  </div>

                                  <div className="border border-[var(--border)] rounded-lg overflow-hidden">
                                    <table className="min-w-full divide-y divide-[var(--border)]">
                                      <thead className="bg-[var(--card)]">
                                        <tr>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            #
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            Timestamp
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            Flow ID
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            Protocol
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            Action
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-[var(--text-muted)]">
                                            Details
                                          </th>
                                        </tr>
                                      </thead>
                                      <tbody className="bg-[var(--card)] divide-y divide-[var(--border)]">
                                        {allAlerts
                                          .slice(0, 50)
                                          .map((individualAlert, alertIdx) => (
                                            <tr
                                              key={alertIdx}
                                              className="hover:bg-[var(--bg)]"
                                            >
                                              <td className="px-3 py-2 text-xs text-[var(--text-muted)]">
                                                {alertIdx + 1}
                                              </td>
                                              <td className="px-3 py-2 text-xs font-mono text-[var(--text-secondary)]">
                                                {new Date(
                                                  individualAlert.timestamp
                                                ).toLocaleTimeString()}
                                              </td>
                                              <td className="px-3 py-2 text-xs font-mono text-[var(--accent)]">
                                                {individualAlert.flow_id}
                                              </td>
                                              <td className="px-3 py-2 text-xs text-[var(--text-secondary)]">
                                                {individualAlert.proto || "N/A"}
                                              </td>
                                              <td className="px-3 py-2">
                                                <span className="px-2 py-1 bg-[var(--status-warning)]/15 text-[var(--status-warning)] rounded text-xs font-semibold">
                                                  {individualAlert.alert
                                                    ?.action || "alert"}
                                                </span>
                                              </td>
                                              <td className="px-3 py-2">
                                                <button
                                                  onClick={() =>
                                                    setSelectedAlert(
                                                      individualAlert
                                                    )
                                                  }
                                                  className="text-[var(--accent)] hover:opacity-80 text-xs flex items-center gap-1"
                                                >
                                                  <Eye className="w-3 h-3" />
                                                  View
                                                </button>
                                              </td>
                                            </tr>
                                          ))}
                                      </tbody>
                                    </table>
                                    {allAlerts.length > 50 && (
                                      <div className="px-4 py-2 bg-[var(--card)] text-center text-xs text-[var(--text-muted)]">
                                        Showing first 50 of {allAlerts.length}{" "}
                                        alerts
                                      </div>
                                    )}
                                  </div>

                                  {/* Summary Stats */}
                                  <div className="mt-3 flex gap-4 text-xs">
                                    <div className="px-3 py-2 bg-[var(--card)] rounded border border-[var(--border)]">
                                      <span className="text-[var(--text-muted)]">
                                        Duration:
                                      </span>
                                      <span className="ml-2 font-semibold text-[var(--text)]">
                                        {item.duration || "N/A"}
                                      </span>
                                    </div>
                                    <div className="px-3 py-2 bg-[var(--card)] rounded border border-[var(--border)]">
                                      <span className="text-[var(--text-muted)]">
                                        Frequency:
                                      </span>
                                      <span className="ml-2 font-semibold text-[var(--text)]">
                                        {item.frequency || "N/A"}
                                      </span>
                                    </div>
                                    <div className="px-3 py-2 bg-[var(--card)] rounded border border-[var(--border)]">
                                      <span className="text-[var(--text-muted)]">
                                        Pattern:
                                      </span>
                                      <span className="ml-2 font-semibold text-[var(--text)]">
                                        {item.pattern || "N/A"}
                                      </span>
                                    </div>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Pagination */}
              <div className="flex justify-between items-center px-4 py-3 border-t border-[var(--border)] bg-[var(--bg)]">
                <div className="text-sm text-[var(--text-muted)] font-mono-data">
                  {totalCount === 0 ? 0 : (page - 1) * itemsPerPage + 1}–
                  {Math.min(page * itemsPerPage, totalCount)} of{" "}
                  {totalCount}
                </div>

                <div className="flex gap-2">
                  <button
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={page === 1}
                    className="px-3 py-1 border border-[var(--border)] rounded disabled:opacity-50 text-[var(--text-secondary)] hover:bg-[var(--card)]"
                  >
                    Prev
                  </button>

                  <span className="px-3 py-1 text-[var(--text-secondary)]">
                    Page {page}/{totalPages}
                  </span>

                  <button
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    disabled={page >= totalPages}
                    className="px-3 py-1 border border-[var(--border)] rounded disabled:opacity-50 text-[var(--text-secondary)] hover:bg-[var(--card)]"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Forensics slide-over drawer */}
      {forensicsQuery && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div
            className="absolute inset-0 bg-black/50"
            onClick={() => setForensicsQuery(null)}
          />
          <div className="relative w-full max-w-4xl h-full bg-[var(--bg)] shadow-2xl overflow-y-auto">
            <ForensicsDetails
              dark={dark}
              search={forensicsQuery}
              onClose={() => setForensicsQuery(null)}
            />
          </div>
        </div>
      )}

      {/* Alert Details Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-lg shadow-xl max-w-3xl w-full max-h-[90vh] overflow-y-auto">
            <div className="p-6">
              <div className="flex justify-between items-start mb-4">
                <h3 className="text-lg font-semibold text-[var(--text)]">
                  Alert Details
                </h3>
                <button
                  onClick={() => setSelectedAlert(null)}
                  className="text-[var(--text-muted)] hover:text-[var(--text)]"
                >
                  ✕
                </button>
              </div>

              <div className="space-y-4">
                <div>
                  <label className="text-sm font-medium text-[var(--text-muted)]">
                    Signature
                  </label>
                  <p className="text-[var(--text)]">
                    {selectedAlert.alert?.signature}
                  </p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium text-[var(--text-muted)]">
                      Source IP
                    </label>
                    <p className="text-[var(--text)] font-mono">
                      {selectedAlert.src_ip}
                    </p>
                  </div>
                  <div>
                    <label className="text-sm font-medium text-[var(--text-muted)]">
                      Destination IP
                    </label>
                    <p className="text-[var(--text)] font-mono">
                      {selectedAlert.dest_ip}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium text-[var(--text-muted)]">
                      Flow ID
                    </label>
                    <p className="text-[var(--text)] font-mono">
                      {selectedAlert.flow_id}
                    </p>
                  </div>
                  <div>
                    <label className="text-sm font-medium text-[var(--text-muted)]">
                      Protocol
                    </label>
                    <p className="text-[var(--text)]">
                      {selectedAlert.proto}
                    </p>
                  </div>
                </div>

                <div>
                  <label className="text-sm font-medium text-[var(--text-muted)]">
                    Timestamp
                  </label>
                  <p className="text-[var(--text)]">
                    {new Date(selectedAlert.timestamp).toLocaleString()}
                  </p>
                </div>

                <div>
                  <label className="text-sm font-medium text-[var(--text-muted)]">
                    Full JSON
                  </label>
                  <pre className="mt-2 p-4 bg-[var(--bg)] rounded text-xs overflow-x-auto">
                    {JSON.stringify(selectedAlert, null, 2)}
                  </pre>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
