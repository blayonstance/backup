// api.js - Enhanced with deduplication and flow-aware endpoints

/* ═══════════════════════════════════════════════════════════════
   EXISTING ENDPOINTS (Unchanged - Backward Compatible)
═══════════════════════════════════════════════════════════════ */

export async function fetchAllEvents() {
  try {
    const res = await fetch("http://localhost:5000/api/alerts", {
      method: "GET",
    });

    if (!res.ok) {
      console.error("Server responded with status:", res.status);
      return [];
    }

    const data = await res.json();
    return Array.isArray(data) ? data : [];
  } catch (err) {
    console.error("Error fetching events:", err);
    return [];
  }
}

export async function fetchForensics({ signature, src, dest }) {
  const q = new URLSearchParams({ signature, src, dest });
  const res = await fetch(`http://localhost:5000/api/forensics?${q}`);
  return res.json();
}

export async function fetchGeoIP(ip) {
  const res = await fetch(`http://localhost:5000/api/geoip?ip=${ip}`);
  return res.json();
}

export async function fetchVT(hash) {
  const res = await fetch(`http://localhost:5000/api/vt-lookup?hash=${hash}`);
  return res.json();
}

export function downloadPCAP(src, dest) {
  window.location = `http://localhost:5000/api/extract-pcap?src=${src}&dest=${dest}`;
}

/* ═══════════════════════════════════════════════════════════════
   ✨ NEW ENDPOINTS - Deduplication & Flow-Aware Features
═══════════════════════════════════════════════════════════════ */

/**
 * Fetch deduplicated alerts with grouping options
 * @param {Object} options - Configuration options
 * @param {number} options.timeWindow - Time window in minutes (default: 60)
 * @param {string} options.groupingMode - 'flow' or 'signature' (default: 'flow')
 * @returns {Promise<Object>} Deduplicated alerts data
 */
export async function fetchDeduplicatedAlerts(options = {}) {
  const { timeWindow = 60, groupingMode = "flow" } = options;

  try {
    const params = new URLSearchParams({
      timeWindow: timeWindow.toString(),
      groupingMode,
    });

    const res = await fetch(
      `http://localhost:5000/api/alerts-deduplicated?${params}`
    );

    if (!res.ok) {
      console.error("Failed to fetch deduplicated alerts:", res.status);
      return null;
    }

    return await res.json();
  } catch (err) {
    console.error("Error fetching deduplicated alerts:", err);
    return null;
  }
}

/**
 * Fetch all alerts in a specific flow
 * @param {string|number} flowId - The flow ID to fetch
 * @returns {Promise<Object>} Flow details with all alerts
 */
export async function fetchFlowDetails(flowId) {
  try {
    const res = await fetch(`http://localhost:5000/api/flow-details/${flowId}`);

    if (!res.ok) {
      console.error("Failed to fetch flow details:", res.status);
      return null;
    }

    return await res.json();
  } catch (err) {
    console.error("Error fetching flow details:", err);
    return null;
  }
}

/**
 * Fetch all alerts in a deduplication group
 * @param {Object} params - Group parameters
 * @param {string} params.signature - Alert signature
 * @param {string} params.src_ip - Source IP address
 * @param {string} params.dest_ip - Destination IP (optional)
 * @param {string|number} params.dest_port - Destination port (optional)
 * @returns {Promise<Object>} Group details with all alerts
 */
export async function fetchGroupDetails(params) {
  try {
    const queryParams = new URLSearchParams();

    if (params.signature) queryParams.append("signature", params.signature);
    if (params.src_ip) queryParams.append("src_ip", params.src_ip);
    if (params.dest_ip) queryParams.append("dest_ip", params.dest_ip);
    if (params.dest_port) queryParams.append("dest_port", params.dest_port);

    const res = await fetch(
      `http://localhost:5000/api/group-details?${queryParams}`
    );

    if (!res.ok) {
      console.error("Failed to fetch group details:", res.status);
      return null;
    }

    return await res.json();
  } catch (err) {
    console.error("Error fetching group details:", err);
    return null;
  }
}

/**
 * Fetch dashboard summary statistics
 * @returns {Promise<Object>} Dashboard summary data
 */
export async function fetchDashboardSummary() {
  try {
    const res = await fetch("http://localhost:5000/api/dashboard-summary");

    if (!res.ok) {
      console.error("Failed to fetch dashboard summary:", res.status);
      return null;
    }

    return await res.json();
  } catch (err) {
    console.error("Error fetching dashboard summary:", err);
    return null;
  }
}

/**
 * Fetch detailed alert information
 * @param {string} timestamp - Alert timestamp
 * @returns {Promise<Object>} Detailed alert data
 */
export async function fetchAlertDetail(timestamp) {
  try {
    const encodedTimestamp = encodeURIComponent(timestamp);
    const res = await fetch(
      `http://localhost:5000/api/alert-detail/${encodedTimestamp}`
    );

    if (!res.ok) {
      console.error("Failed to fetch alert detail:", res.status);
      return null;
    }

    return await res.json();
  } catch (err) {
    console.error("Error fetching alert detail:", err);
    return null;
  }
}
