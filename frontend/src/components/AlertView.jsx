import React, { useMemo, useState, useEffect } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  LineChart,
  Line,
  Legend,
} from "recharts";
import {
  Repeat,
  AlertCircle,
  ChevronDown,
  ChevronRight,
  Eye,
} from "lucide-react";

const PIE_COLORS = [
  "#8b5cf6",
  "#ec4899",
  "#10b981",
  "#f59e0b",
  "#3b82f6",
  "#ef4444",
  "#14b8a6",
  "#f97316",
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

function categorizeAlert(event) {
  if (!event || event.event_type !== "alert") return "Other";
  const sig = event.alert?.signature?.toLowerCase() || "";

  if (sig.includes("protocol")) return "Generic Protocol";
  if (sig.includes("trojan") || sig.includes("bad traffic"))
    return "Potentially Bad Traffic";
  if (sig.includes("scan")) return "Network Trojan";
  if (sig.includes("misc")) return "Misc Activity";
  if (sig.includes("not suspicious")) return "Not Suspicious Traffic";
  return "Potential Corporate Privacy Violation";
}

function calculateRiskScore(event) {
  const severity = event.alert?.severity ?? 3;
  const sig = event.alert?.signature?.toLowerCase() || "";

  let impact = 0.5;
  if (sig.includes("trojan") || sig.includes("malware")) impact = 0.9;
  else if (sig.includes("brute") || sig.includes("exploit")) impact = 0.8;
  else if (sig.includes("scan")) impact = 0.4;
  else if (sig.includes("suspicious")) impact = 0.6;

  const severityWeight = severity === 1 ? 1.0 : severity === 2 ? 0.7 : 0.4;
  const confidence = 0.85;

  return Math.min(Math.round(severityWeight * impact * confidence * 100), 100);
}

function getRiskLevel(score) {
  if (score >= 76) return "CRITICAL";
  if (score >= 51) return "HIGH";
  if (score >= 21) return "MEDIUM";
  return "LOW";
}

export default function AlertsView({ events = [], loading }) {
  const [activeView, setActiveView] = useState("overview");
  const [deduplicationEnabled, setDeduplicationEnabled] = useState(true);
  const [groupingMode, setGroupingMode] = useState("flow"); // ✨ NEW: flow or signature mode
  const [deduplicatedData, setDeduplicatedData] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [expandedRows, setExpandedRows] = useState(new Set()); // ✨ NEW: track expanded rows
  const [page, setPage] = useState(1);
  const itemsPerPage = 20;

  const alerts = events.filter((e) => e.event_type === "alert");

  // Fetch deduplicated alerts from backend with grouping mode
  useEffect(() => {
    if (deduplicationEnabled && alerts.length > 0) {
      fetch(
        `http://localhost:5000/api/alerts-deduplicated?timeWindow=60&groupingMode=${groupingMode}`
      )
        .then((r) => r.json())
        .then(setDeduplicatedData)
        .catch(console.error);
    }
  }, [deduplicationEnabled, groupingMode, alerts.length]);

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
      const rounded = new Date(
        Math.floor(time.getTime() / (5 * 60 * 1000)) * (5 * 60 * 1000)
      );
      const key = rounded.toLocaleTimeString("en-US", {
        hour: "2-digit",
        minute: "2-digit",
      });

      if (!buckets[key])
        buckets[key] = { time: key, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

      const score = calculateRiskScore(a);
      const level = getRiskLevel(score);
      buckets[key][level]++;
    });

    return Object.values(buckets).slice(-20);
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
    ).map(([name, value]) => ({ name, value }));
  }, [alerts, deduplicationEnabled, deduplicatedData]);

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

  const totalPages = Math.max(
    1,
    Math.ceil(displayAlerts.length / itemsPerPage)
  );
  const paginated = displayAlerts.slice(
    (page - 1) * itemsPerPage,
    page * itemsPerPage
  );

  const recentTimeline = displayAlerts.slice(-10).reverse();

  const handleForensicsNavigation = (alert) => {
    const actualAlert = alert.representativeAlert || alert;
    const signature = encodeURIComponent(actualAlert.alert?.signature || "");
    const src = encodeURIComponent(actualAlert.src_ip || "");
    const dest = encodeURIComponent(actualAlert.dest_ip || "");
    window.location.href = `/forensics?signature=${signature}&src=${src}&dest=${dest}`;
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      {/* Header */}
      <div className="bg-white dark:bg-gray-800 shadow mb-6">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <div className="flex justify-between items-center">
            <div>
              <h1 className="text-3xl font-bold text-gray-900 dark:text-white">
                Network Alerts
              </h1>
              <p className="text-gray-600 dark:text-gray-400 mt-1">
                Real-time security event monitoring
              </p>
            </div>

            {/* ✨ ENHANCED: Deduplication controls with grouping mode */}
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <label className="flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={deduplicationEnabled}
                    onChange={(e) => setDeduplicationEnabled(e.target.checked)}
                    className="w-4 h-4 text-purple-600 bg-gray-100 border-gray-300 rounded focus:ring-purple-500"
                  />
                  <span className="ml-2 text-sm font-medium text-gray-900 dark:text-gray-300">
                    Deduplicate Alerts
                  </span>
                </label>
              </div>

              {deduplicationEnabled && (
                <select
                  value={groupingMode}
                  onChange={(e) => setGroupingMode(e.target.value)}
                  className="px-3 py-2 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
                >
                  <option value="flow">Flow Mode (Each session)</option>
                  <option value="signature">Signature Mode (Aggregate)</option>
                </select>
              )}
            </div>
          </div>

          {/* ✨ ENHANCED: Deduplication stats with flow info */}
          {deduplicationEnabled && deduplicatedData && (
            <div className="mt-4 flex gap-4 text-sm">
              <div className="px-3 py-2 bg-purple-50 dark:bg-purple-900/20 rounded-lg">
                <span className="text-purple-700 dark:text-purple-300 font-medium">
                  Original: {deduplicatedData.originalCount}
                </span>
              </div>
              <div className="px-3 py-2 bg-green-50 dark:bg-green-900/20 rounded-lg">
                <span className="text-green-700 dark:text-green-300 font-medium">
                  Deduplicated: {deduplicatedData.deduplicatedCount}
                </span>
              </div>
              <div className="px-3 py-2 bg-blue-50 dark:bg-blue-900/20 rounded-lg">
                <span className="text-blue-700 dark:text-blue-300 font-medium">
                  {deduplicatedData.reductionPercentage}% reduction
                </span>
              </div>
              {deduplicatedData.totalUniqueFlows && (
                <div className="px-3 py-2 bg-indigo-50 dark:bg-indigo-900/20 rounded-lg">
                  <span className="text-indigo-700 dark:text-indigo-300 font-medium">
                    {deduplicatedData.totalUniqueFlows} unique flows
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 mb-6">
        <div className="flex gap-2 border-b border-gray-200 dark:border-gray-700">
          {["overview", "messages"].map((view) => (
            <button
              key={view}
              onClick={() => setActiveView(view)}
              className={`px-4 py-2 font-medium transition-colors ${
                activeView === view
                  ? "text-purple-600 dark:text-purple-400 border-b-2 border-purple-600 dark:border-purple-400"
                  : "text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"
              }`}
            >
              {view.charAt(0).toUpperCase() + view.slice(1)}
            </button>
          ))}
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pb-12">
        {/* OVERVIEW TAB */}
        {activeView === "overview" && (
          <>
            {/* Severity Distribution */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
              {Object.entries(severityCounts).map(([level, count]) => (
                <div
                  key={level}
                  className="bg-white dark:bg-gray-800 rounded-lg shadow p-6"
                >
                  <div className="text-sm font-medium text-gray-600 dark:text-gray-400 mb-2">
                    {level}
                  </div>
                  <div
                    className={`text-3xl font-bold ${
                      level === "CRITICAL"
                        ? "text-red-600"
                        : level === "HIGH"
                        ? "text-orange-600"
                        : level === "MEDIUM"
                        ? "text-yellow-600"
                        : "text-blue-600"
                    }`}
                  >
                    {count}
                  </div>
                </div>
              ))}
            </div>

            {/* Charts Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              {/* Timeline Chart */}
              <div className="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                  Alert Timeline
                </h3>
                <ResponsiveContainer width="100%" height={250}>
                  <LineChart data={timeBuckets}>
                    <XAxis dataKey="time" stroke="#6b7280" />
                    <YAxis stroke="#6b7280" />
                    <Tooltip />
                    <Legend />
                    <Line
                      type="monotone"
                      dataKey="CRITICAL"
                      stroke="#ef4444"
                      strokeWidth={2}
                    />
                    <Line
                      type="monotone"
                      dataKey="HIGH"
                      stroke="#f59e0b"
                      strokeWidth={2}
                    />
                    <Line
                      type="monotone"
                      dataKey="MEDIUM"
                      stroke="#eab308"
                      strokeWidth={2}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              {/* Category Distribution */}
              <div className="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                  Alert Categories
                </h3>
                <ResponsiveContainer width="100%" height={250}>
                  <PieChart>
                    <Pie
                      data={categoryData}
                      cx="50%"
                      cy="50%"
                      labelLine={false}
                      label={(entry) => entry.name}
                      outerRadius={80}
                      fill="#8884d8"
                      dataKey="value"
                    >
                      {categoryData.map((entry, index) => (
                        <Cell
                          key={`cell-${index}`}
                          fill={PIE_COLORS[index % PIE_COLORS.length]}
                        />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Top Sources */}
            <div className="bg-white dark:bg-gray-800 rounded-lg shadow p-6 mb-6">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                Top Attack Sources
              </h3>
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={topSources}>
                  <XAxis dataKey="ip" stroke="#6b7280" />
                  <YAxis stroke="#6b7280" />
                  <Tooltip />
                  <Bar dataKey="count" fill="#8b5cf6" />
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Recent Timeline */}
            <div className="bg-white dark:bg-gray-800 rounded-lg shadow p-6">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-4">
                Recent Activity
              </h3>
              <div className="space-y-3">
                {recentTimeline.map((item, i) => {
                  const alert = item.representativeAlert || item;
                  const count = item.count || 1;
                  const flowCount = item.flowCount || 1;
                  const riskScore = calculateRiskScore(alert);
                  const riskLevel = getRiskLevel(riskScore);

                  return (
                    <div
                      key={i}
                      className="flex items-center gap-4 p-3 bg-gray-50 dark:bg-gray-700 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-600 cursor-pointer"
                      onClick={() => handleForensicsNavigation(item)}
                    >
                      <div
                        className={`w-2 h-2 rounded-full ${
                          riskLevel === "CRITICAL"
                            ? "bg-red-500"
                            : riskLevel === "HIGH"
                            ? "bg-orange-500"
                            : riskLevel === "MEDIUM"
                            ? "bg-yellow-500"
                            : "bg-blue-500"
                        }`}
                      />
                      <div className="flex-1 min-w-0">
                        <div className="text-sm font-medium text-gray-900 dark:text-white truncate">
                          {alert.alert?.signature || item.signature}
                        </div>
                        <div className="text-xs text-gray-600 dark:text-gray-400">
                          {alert.src_ip || item.sourceIp} →{" "}
                          {alert.dest_ip || item.destIp}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {count > 1 && (
                          <span className="bg-purple-100 dark:bg-purple-900 text-purple-700 dark:text-purple-300 px-2 py-1 rounded text-xs font-semibold flex items-center gap-1">
                            <Repeat className="w-3 h-3" />
                            {count}x
                          </span>
                        )}
                        {flowCount > 1 && (
                          <span className="bg-indigo-100 dark:bg-indigo-900 text-indigo-700 dark:text-indigo-300 px-2 py-1 rounded text-xs font-semibold">
                            {flowCount} flows
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-gray-500 dark:text-gray-400">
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
            <div className="bg-white dark:bg-gray-800 rounded-lg shadow mb-6 p-6">
              <div className="text-4xl font-bold text-gray-900 dark:text-white mb-4">
                {displayAlerts.length}{" "}
                {deduplicationEnabled ? "Unique" : "Total"} Alerts
              </div>

              <ResponsiveContainer width="100%" height={200}>
                <LineChart data={timeBuckets}>
                  <XAxis dataKey="time" stroke="#6b7280" />
                  <YAxis stroke="#6b7280" />
                  <Tooltip />
                  <Line
                    type="monotone"
                    dataKey="CRITICAL"
                    stroke="#ef4444"
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="HIGH"
                    stroke="#f59e0b"
                    strokeWidth={2}
                  />
                  <Line
                    type="monotone"
                    dataKey="MEDIUM"
                    stroke="#eab308"
                    strokeWidth={2}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>

            {/* ✨ ENHANCED: Alert Table with Drill-Down */}
            <div className="bg-white dark:bg-gray-800 rounded-lg shadow overflow-hidden">
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                  <thead className="bg-gray-100 dark:bg-gray-700">
                    <tr>
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300 w-8"></th>
                      )}
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                          Count
                        </th>
                      )}
                      {deduplicationEnabled && (
                        <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                          Flows
                        </th>
                      )}
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                        Time
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                        Severity
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                        Signature
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                        Src IP
                      </th>
                      <th className="px-4 py-3 text-left text-xs font-medium uppercase text-gray-700 dark:text-gray-300">
                        Dst IP
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                    {paginated.map((item, i) => {
                      const actualIndex = (page - 1) * itemsPerPage + i;
                      const isExpanded = expandedRows.has(actualIndex);
                      const alert = item.representativeAlert || item;
                      const count = item.count || 1;
                      const flowCount = item.flowCount || 1;
                      const allAlerts = item.allAlerts || [];
                      const riskScore = calculateRiskScore(alert);
                      const riskLevel = getRiskLevel(riskScore);

                      return (
                        <React.Fragment key={i}>
                          {/* Main Row */}
                          <tr className="hover:bg-gray-50 dark:hover:bg-gray-700 transition-colors">
                            {/* ✨ NEW: Expand/Collapse Button */}
                            {deduplicationEnabled && (
                              <td className="px-4 py-3">
                                {count > 1 && (
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      toggleRow(actualIndex);
                                    }}
                                    className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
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
                                  <span className="bg-purple-100 dark:bg-purple-900 text-purple-700 dark:text-purple-300 px-2 py-1 rounded text-xs font-semibold flex items-center gap-1 w-fit">
                                    <Repeat className="w-3 h-3" />
                                    {count}x
                                  </span>
                                ) : (
                                  <span className="text-gray-400 text-xs">
                                    1
                                  </span>
                                )}
                              </td>
                            )}

                            {/* ✨ NEW: Flow Count Badge */}
                            {deduplicationEnabled && (
                              <td className="px-4 py-3">
                                {flowCount > 1 ? (
                                  <span className="bg-indigo-100 dark:bg-indigo-900 text-indigo-700 dark:text-indigo-300 px-2 py-1 rounded text-xs font-semibold">
                                    {flowCount}
                                  </span>
                                ) : (
                                  <span className="text-gray-400 text-xs">
                                    1
                                  </span>
                                )}
                              </td>
                            )}

                            <td className="px-4 py-3 text-sm text-gray-700 dark:text-gray-300">
                              {new Date(alert.timestamp).toLocaleString()}
                            </td>
                            <td className="px-4 py-3">
                              <span
                                className={`px-2 py-1 rounded text-xs font-semibold ${
                                  riskLevel === "CRITICAL"
                                    ? "bg-red-100 text-red-700 dark:bg-red-900 dark:text-red-300"
                                    : riskLevel === "HIGH"
                                    ? "bg-orange-100 text-orange-700 dark:bg-orange-900 dark:text-orange-300"
                                    : riskLevel === "MEDIUM"
                                    ? "bg-yellow-100 text-yellow-700 dark:bg-yellow-900 dark:text-yellow-300"
                                    : "bg-blue-100 text-blue-700 dark:bg-blue-900 dark:text-blue-300"
                                }`}
                              >
                                {riskLevel}
                              </span>
                            </td>
                            <td
                              className="px-4 py-3 text-sm text-gray-700 dark:text-gray-300 cursor-pointer hover:text-purple-600 dark:hover:text-purple-400"
                              onClick={() => handleForensicsNavigation(item)}
                            >
                              {alert.alert?.signature ||
                                item.signature ||
                                "N/A"}
                            </td>
                            <td className="px-4 py-3 text-sm font-mono text-gray-700 dark:text-gray-300">
                              {alert.src_ip || item.sourceIp || "N/A"}
                            </td>
                            <td className="px-4 py-3 text-sm font-mono text-gray-700 dark:text-gray-300">
                              {alert.dest_ip || item.destIp || "N/A"}
                            </td>
                          </tr>

                          {/* ✨ NEW: Expanded Row - Drill-Down Table */}
                          {isExpanded && allAlerts.length > 0 && (
                            <tr>
                              <td
                                colSpan="8"
                                className="px-4 py-4 bg-gray-50 dark:bg-gray-900/50"
                              >
                                <div className="ml-8">
                                  <div className="mb-3 flex items-center justify-between">
                                    <h4 className="font-semibold text-gray-900 dark:text-white">
                                      Individual Alerts ({allAlerts.length}{" "}
                                      total)
                                    </h4>
                                    <span className="text-sm text-gray-600 dark:text-gray-400">
                                      First:{" "}
                                      {new Date(
                                        item.firstSeen
                                      ).toLocaleString()}{" "}
                                      → Last:{" "}
                                      {new Date(item.lastSeen).toLocaleString()}
                                    </span>
                                  </div>

                                  <div className="border border-gray-200 dark:border-gray-700 rounded-lg overflow-hidden">
                                    <table className="min-w-full divide-y divide-gray-200 dark:divide-gray-700">
                                      <thead className="bg-gray-100 dark:bg-gray-800">
                                        <tr>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            #
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            Timestamp
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            Flow ID
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            Protocol
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            Action
                                          </th>
                                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                                            Details
                                          </th>
                                        </tr>
                                      </thead>
                                      <tbody className="bg-white dark:bg-gray-800 divide-y divide-gray-200 dark:divide-gray-700">
                                        {allAlerts
                                          .slice(0, 50)
                                          .map((individualAlert, alertIdx) => (
                                            <tr
                                              key={alertIdx}
                                              className="hover:bg-gray-50 dark:hover:bg-gray-700"
                                            >
                                              <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400">
                                                {alertIdx + 1}
                                              </td>
                                              <td className="px-3 py-2 text-xs font-mono text-gray-700 dark:text-gray-300">
                                                {new Date(
                                                  individualAlert.timestamp
                                                ).toLocaleTimeString()}
                                              </td>
                                              <td className="px-3 py-2 text-xs font-mono text-indigo-600 dark:text-indigo-400">
                                                {individualAlert.flow_id}
                                              </td>
                                              <td className="px-3 py-2 text-xs text-gray-700 dark:text-gray-300">
                                                {individualAlert.proto || "N/A"}
                                              </td>
                                              <td className="px-3 py-2">
                                                <span className="px-2 py-1 bg-yellow-100 dark:bg-yellow-900 text-yellow-700 dark:text-yellow-300 rounded text-xs font-semibold">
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
                                                  className="text-purple-600 dark:text-purple-400 hover:text-purple-800 dark:hover:text-purple-300 text-xs flex items-center gap-1"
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
                                      <div className="px-4 py-2 bg-gray-100 dark:bg-gray-800 text-center text-xs text-gray-600 dark:text-gray-400">
                                        Showing first 50 of {allAlerts.length}{" "}
                                        alerts
                                      </div>
                                    )}
                                  </div>

                                  {/* Summary Stats */}
                                  <div className="mt-3 flex gap-4 text-xs">
                                    <div className="px-3 py-2 bg-white dark:bg-gray-800 rounded border border-gray-200 dark:border-gray-700">
                                      <span className="text-gray-600 dark:text-gray-400">
                                        Duration:
                                      </span>
                                      <span className="ml-2 font-semibold text-gray-900 dark:text-white">
                                        {item.duration || "N/A"}
                                      </span>
                                    </div>
                                    <div className="px-3 py-2 bg-white dark:bg-gray-800 rounded border border-gray-200 dark:border-gray-700">
                                      <span className="text-gray-600 dark:text-gray-400">
                                        Frequency:
                                      </span>
                                      <span className="ml-2 font-semibold text-gray-900 dark:text-white">
                                        {item.frequency || "N/A"}
                                      </span>
                                    </div>
                                    <div className="px-3 py-2 bg-white dark:bg-gray-800 rounded border border-gray-200 dark:border-gray-700">
                                      <span className="text-gray-600 dark:text-gray-400">
                                        Pattern:
                                      </span>
                                      <span className="ml-2 font-semibold text-gray-900 dark:text-white">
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
              <div className="flex justify-between items-center px-4 py-3 border-t border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800">
                <div className="text-sm text-gray-600 dark:text-gray-400">
                  {(page - 1) * itemsPerPage + 1}–
                  {Math.min(page * itemsPerPage, displayAlerts.length)} of{" "}
                  {displayAlerts.length}
                </div>

                <div className="flex gap-2">
                  <button
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={page === 1}
                    className="px-3 py-1 border border-gray-300 dark:border-gray-600 rounded disabled:opacity-50 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700"
                  >
                    Prev
                  </button>

                  <span className="px-3 py-1 text-gray-700 dark:text-gray-300">
                    Page {page}/{totalPages}
                  </span>

                  <button
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    disabled={page >= totalPages}
                    className="px-3 py-1 border border-gray-300 dark:border-gray-600 rounded disabled:opacity-50 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      {/* ✨ NEW: Alert Details Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl max-w-3xl w-full max-h-[90vh] overflow-y-auto">
            <div className="p-6">
              <div className="flex justify-between items-start mb-4">
                <h3 className="text-xl font-bold text-gray-900 dark:text-white">
                  Alert Details
                </h3>
                <button
                  onClick={() => setSelectedAlert(null)}
                  className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
                >
                  ✕
                </button>
              </div>

              <div className="space-y-4">
                <div>
                  <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                    Signature
                  </label>
                  <p className="text-gray-900 dark:text-white">
                    {selectedAlert.alert?.signature}
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                      Source IP
                    </label>
                    <p className="text-gray-900 dark:text-white font-mono">
                      {selectedAlert.src_ip}
                    </p>
                  </div>
                  <div>
                    <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                      Destination IP
                    </label>
                    <p className="text-gray-900 dark:text-white font-mono">
                      {selectedAlert.dest_ip}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                      Flow ID
                    </label>
                    <p className="text-gray-900 dark:text-white font-mono">
                      {selectedAlert.flow_id}
                    </p>
                  </div>
                  <div>
                    <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                      Protocol
                    </label>
                    <p className="text-gray-900 dark:text-white">
                      {selectedAlert.proto}
                    </p>
                  </div>
                </div>

                <div>
                  <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                    Timestamp
                  </label>
                  <p className="text-gray-900 dark:text-white">
                    {new Date(selectedAlert.timestamp).toLocaleString()}
                  </p>
                </div>

                <div>
                  <label className="text-sm font-medium text-gray-600 dark:text-gray-400">
                    Full JSON
                  </label>
                  <pre className="mt-2 p-4 bg-gray-100 dark:bg-gray-900 rounded text-xs overflow-x-auto">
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
