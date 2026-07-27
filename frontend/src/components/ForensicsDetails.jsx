import React, { useEffect, useState, useMemo } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  STATUS_COLORS_LIGHT,
  STATUS_COLORS_DARK,
  calculateRiskScore,
  getRiskLevel,
} from "./lib/severity";
import {
  extractCveIds,
  MAPPABLE_CATEGORIES,
} from "./lib/threatIntel";

/**
 * ForensicsDetails.jsx
 * - Fetches a flow_id-correlated bundle from /api/forensics: the anchor
 *   alert, any other alerts on the same flow, and every sibling eve.json
 *   record (flow/http/tls/dns/ssh/fileinfo/quic/dhcp/snmp/anomaly) sharing
 *   that flow_id. Suricata logs protocol context as separate log lines
 *   correlated by flow_id rather than embedding it on the alert itself, so
 *   this merge is what makes tabs like TLS/DNS/SSH have real content.
 * - Tabs are derived per-event: a protocol tab only renders when either the
 *   flow's app_proto matches it or correlated data for it exists, so an
 *   SSH alert doesn't show an empty HTTP tab and vice versa. If a protocol
 *   was expected (app_proto matches) but no correlated record was found,
 *   the tab still renders with an explanation instead of a bare "No data".
 * - GeoIP lookup via /api/geoip
 * - VirusTotal lookup via /api/vt-lookup (backend must call VT)
 * - PCAP extraction link to /api/extract-pcap
 * - Threat score = shared calculateRiskScore (same logic AlertView uses)
 *   plus VT-result bonuses.
 *
 * Requires backend routes:
 * - GET /api/forensics?signature=...&src=...&dest=...&flow_id=...&timestamp=...
 * - GET /api/geoip?ip=...
 * - GET /api/vt-lookup?hash=...
 * - GET /api/vt-lookup?ip=...
 * - GET /api/extract-pcap?src=...&dest=...
 *
 * Uses fetch(..., { credentials: "include" })
 */

const EMPTY_CORRELATED = {
  flow: [],
  http: [],
  tls: [],
  dns: [],
  ssh: [],
  fileinfo: [],
  quic: [],
  dhcp: [],
  snmp: [],
  anomaly: [],
};

// Renders either as the routed /forensics page (params from the URL) or
// embedded in AlertView's slide-over drawer: `search` overrides the URL
// query string and `onClose` replaces Back-navigation with closing the
// drawer, so the alert list underneath keeps its scroll/filter state.
export default function ForensicsDetails({ dark = false, search = null, onClose = null }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState(null);
  const [geoInfo, setGeoInfo] = useState(null);
  const [vtResult, setVtResult] = useState(null);
  const [vtLoading, setVtLoading] = useState(false);
  const [vtLoadingHash, setVtLoadingHash] = useState(null);
  const [error, setError] = useState(null);

  const [vtSrcResult, setVtSrcResult] = useState(null);
  const [vtDestResult, setVtDestResult] = useState(null);
  const [vtIpLoading, setVtIpLoading] = useState(false);

  const [intelResults, setIntelResults] = useState({});
  const [intelLoadingKey, setIntelLoadingKey] = useState(null);
  const [openIntelKey, setOpenIntelKey] = useState(null);

  const params = useMemo(
    () => new URLSearchParams(search ?? location.search),
    [search, location.search]
  );
  const qSignature = params.get("signature") || "";
  const qSrc = params.get("src") || "";
  const qDest = params.get("dest") || "";
  const qFlowId = params.get("flow_id") || "";
  const qTimestamp = params.get("timestamp") || "";

  useEffect(() => {
    async function fetchForensics() {
      setLoading(true);
      setError(null);
      setTab(null);
      try {
        const qs = new URLSearchParams({
          signature: qSignature,
          src: qSrc,
          dest: qDest,
        });
        if (qFlowId) qs.set("flow_id", qFlowId);
        if (qTimestamp) qs.set("timestamp", qTimestamp);

        const resp = await fetch(`/api/forensics?${qs.toString()}`, {
          credentials: "include",
        });

        if (!resp.ok) {
          throw new Error(`Server responded ${resp.status}`);
        }

        const json = await resp.json();
        setData(json);
      } catch (e) {
        console.error("Forensics fetch error:", e);
        setError(e.message || "Failed to fetch forensics");
        setData(null);
      } finally {
        setLoading(false);
      }
    }

    fetchForensics();
  }, [qSignature, qSrc, qDest, qFlowId, qTimestamp]);

  // GeoIP lookup for both src and dest
  useEffect(() => {
    async function fetchGeo() {
      if (!qSrc && !qDest) {
        setGeoInfo(null);
        return;
      }
      try {
        const [a, b] = await Promise.all([
          qSrc
            ? fetch(`/api/geoip?ip=${encodeURIComponent(qSrc)}`, {
                credentials: "include",
              }).then(async (r) => {
                if (!r.ok) throw new Error("GeoIP request failed (src)");
                return r.json();
              })
            : Promise.resolve(null),

          qDest
            ? fetch(`/api/geoip?ip=${encodeURIComponent(qDest)}`, {
                credentials: "include",
              }).then(async (r) => {
                if (!r.ok) throw new Error("GeoIP request failed (dest)");
                return r.json();
              })
            : Promise.resolve(null),
        ]);

        setGeoInfo({
          src: a
            ? { geo: a.geo || null, reason: a.reason || null, lowConfidence: !!a.lowConfidence }
            : null,
          dest: b
            ? { geo: b.geo || null, reason: b.reason || null, lowConfidence: !!b.lowConfidence }
            : null,
        });
      } catch (e) {
        console.error("GeoIP error:", e.message);
        setGeoInfo(null);
      }
    }

    fetchGeo();
  }, [qSrc, qDest]);

  const anchor = data?.anchor || null;
  const otherAlerts = data?.otherAlerts || [];
  const correlated = data?.correlated || EMPTY_CORRELATED;
  const matchConfidence = data?.matchConfidence || null;

  // Prefer the anchor alert's own app_proto; fall back to the correlated
  // flow record's app_proto. "failed" means Suricata couldn't determine
  // the app-layer protocol for this flow.
  const appProto = useMemo(() => {
    const raw = anchor?.app_proto;
    if (raw && raw !== "failed") return raw;
    const flowProto = correlated.flow?.[0]?.app_proto;
    if (flowProto && flowProto !== "failed") return flowProto;
    // app_proto is "failed" when Suricata couldn't parse the app layer;
    // app_proto_tc (to-client direction) sometimes still identifies it.
    return anchor?.app_proto_tc || correlated.flow?.[0]?.app_proto_tc || null;
  }, [anchor, correlated]);

  const flowSummary =
    correlated.flow?.[0]?.flow || anchor?.flow || null;

  const fileItems = useMemo(() => {
    const fromFileinfoEvents = (correlated.fileinfo || [])
      .map((f) => f.fileinfo)
      .filter(Boolean);
    const fromAnchor = Array.isArray(anchor?.files) ? anchor.files : [];
    const merged = [...fromFileinfoEvents, ...fromAnchor];
    const seen = new Set();
    return merged.filter((f) => {
      const key = `${f.filename}|${f.tx_id}|${f.size}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [correlated, anchor]);

  const httpObj = correlated.http?.[0]?.http || anchor?.http || null;
  const tlsObj = correlated.tls?.[0]?.tls || anchor?.tls || null;

  // Protocol-gated tabs: shown when the flow's app_proto matches (even if
  // no correlated record was found, so we can explain the gap) or when
  // correlated data exists regardless of app_proto detection.
  const PROTOCOL_TABS = [
    { key: "http", label: "HTTP", protoMatch: "http", hasData: !!httpObj },
    { key: "tls", label: "TLS", protoMatch: "tls", hasData: !!tlsObj },
    {
      key: "dns",
      label: "DNS",
      protoMatch: "dns",
      hasData: (correlated.dns || []).length > 0,
    },
    {
      key: "ssh",
      label: "SSH",
      protoMatch: "ssh",
      hasData: (correlated.ssh || []).length > 0,
    },
    {
      key: "quic",
      label: "QUIC",
      protoMatch: "quic",
      hasData: (correlated.quic || []).length > 0,
    },
    {
      key: "dhcp",
      label: "DHCP",
      protoMatch: "dhcp",
      hasData: (correlated.dhcp || []).length > 0,
    },
    {
      key: "snmp",
      label: "SNMP",
      protoMatch: "snmp",
      hasData: (correlated.snmp || []).length > 0,
    },
  ];

  const visibleTabs = useMemo(() => {
    const tabs = [];
    if (anchor) tabs.push("alert");
    tabs.push("network");

    for (const t of PROTOCOL_TABS) {
      if (t.hasData || appProto === t.protoMatch) tabs.push(t.key);
    }

    if (fileItems.length > 0) tabs.push("files");
    if ((correlated.anomaly || []).length > 0) tabs.push("anomaly");
    if (anchor?.payload || anchor?.payload_hex) tabs.push("payload");
    tabs.push("json");
    return tabs;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [anchor, appProto, httpObj, tlsObj, correlated, fileItems]);

  useEffect(() => {
    if (visibleTabs.length > 0 && (!tab || !visibleTabs.includes(tab))) {
      setTab(visibleTabs[0]);
    }
  }, [visibleTabs, tab]);

  const STATUS_COLORS = dark ? STATUS_COLORS_DARK : STATUS_COLORS_LIGHT;
  const riskScore = anchor ? calculateRiskScore(anchor) : 0;
  const riskLevel = getRiskLevel(riskScore);

  const cveIds = useMemo(
    () => (anchor?.alert ? extractCveIds(anchor.alert) : []),
    [anchor]
  );
  const categoryMappable = MAPPABLE_CATEGORIES.has(anchor?.alert?.category);
  const showThreatIntel = cveIds.length > 0 || categoryMappable;

  // Threat score: shared risk score (keeps this in sync with what AlertView
  // shows for the same alert) plus VT-driven bonuses layered on top.
  function computeThreatScore(anchorEvent, vt, vtSrc, vtDest, flow) {
    if (!anchorEvent) return 0;
    let score = calculateRiskScore(anchorEvent);
    try {
      const suspiciousPrefixes = ["185.", "45.67.", "103."];
      if (
        anchorEvent.src_ip &&
        suspiciousPrefixes.some((p) => anchorEvent.src_ip.startsWith(p))
      )
        score += 15;
      if (
        anchorEvent.dest_ip &&
        suspiciousPrefixes.some((p) => anchorEvent.dest_ip.startsWith(p))
      )
        score += 8;

      const malCount = Number(
        vt?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      if (malCount > 0) score += Math.min(30, malCount * 4);

      const srcMalicious = Number(
        vtSrc?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      const srcSuspicious = Number(
        vtSrc?.data?.attributes?.last_analysis_stats?.suspicious || 0
      );
      if (srcMalicious > 0) score += Math.min(20, srcMalicious * 3);
      if (srcSuspicious > 0) score += Math.min(10, srcSuspicious * 2);

      const destMalicious = Number(
        vtDest?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      const destSuspicious = Number(
        vtDest?.data?.attributes?.last_analysis_stats?.suspicious || 0
      );
      if (destMalicious > 0) score += Math.min(18, destMalicious * 3);
      if (destSuspicious > 0) score += Math.min(8, destSuspicious * 2);

      const bytes =
        Number(flow?.bytes_toclient || 0) + Number(flow?.bytes_toserver || 0);
      if (bytes > 1000000) score += 8;
      else if (bytes > 100000) score += 4;

      return Math.min(100, Math.round(score));
    } catch (e) {
      return score;
    }
  }

  async function runVtLookup(hash) {
    if (!hash) return;
    setVtLoading(true);
    setVtLoadingHash(hash);
    setVtResult(null);
    try {
      const res = await fetch(
        `/api/vt-lookup?hash=${encodeURIComponent(hash)}`,
        { credentials: "include" }
      );
      const j = await res.json();
      setVtResult({ hash, ...j });
    } catch (e) {
      console.error("VT lookup error:", e);
      setVtResult({ hash, ok: false, error: e.message });
    } finally {
      setVtLoading(false);
    }
  }

  async function runThreatIntel(key, cveId, category) {
    setIntelLoadingKey(key);
    setOpenIntelKey(key);
    try {
      const qs = new URLSearchParams();
      if (cveId) qs.set("cve", cveId);
      if (category) qs.set("category", category);
      const res = await fetch(`/api/threat-intel?${qs.toString()}`, {
        credentials: "include",
      });
      const json = await res.json();
      setIntelResults((prev) => ({ ...prev, [key]: json }));
    } catch (e) {
      console.error("Threat intel lookup error:", e);
      setIntelResults((prev) => ({
        ...prev,
        [key]: { ok: false, error: e.message },
      }));
    } finally {
      setIntelLoadingKey(null);
    }
  }

  async function runVtIpLookup(ip, isSource = true) {
    if (!ip) return;
    setVtIpLoading(true);
    try {
      const res = await fetch(`/api/vt-lookup?ip=${encodeURIComponent(ip)}`, {
        credentials: "include",
      });
      const j = await res.json();

      if (isSource) {
        setVtSrcResult(j);
      } else {
        setVtDestResult(j);
      }
    } catch (e) {
      console.error("VT IP lookup error:", e);
      const errorResult = { ok: false, error: e.message };
      if (isSource) {
        setVtSrcResult(errorResult);
      } else {
        setVtDestResult(errorResult);
      }
    } finally {
      setVtIpLoading(false);
    }
  }

  if (loading)
    return (
      <div className="p-10 text-center">
        <div className="inline-block px-4 py-2 bg-blue-600 text-white rounded">
          Loading forensic data…
        </div>
      </div>
    );

  if (error)
    return (
      <div className="p-6 text-red-600">
        <strong>Error:</strong> {error}
      </div>
    );

  if (!anchor && (correlated.flow || []).length === 0)
    return (
      <div className="p-8 text-gray-500">
        No forensic record found. Try a broader search in the Search page or
        view the Fast Log.
      </div>
    );

  const threatScore = computeThreatScore(
    anchor,
    vtResult,
    vtSrcResult,
    vtDestResult,
    flowSummary
  );

  const ev = anchor || {};

  return (
    <div className="space-y-6">
      {/* Approximate-match warning */}
      {matchConfidence === "heuristic" && (
        <div className="px-4 py-3 rounded-lg bg-amber-50 dark:bg-amber-900/30 border border-amber-300 dark:border-amber-700 text-amber-800 dark:text-amber-300 text-sm">
          Approximate match — this link didn't include a flow ID, so the
          record shown was matched by IP pair and closest timestamp rather
          than Suricata's own flow correlation. It may not be the exact
          event you selected.
        </div>
      )}

      {!anchor && (
        <div className="px-4 py-3 rounded-lg bg-gray-100 dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm">
          No alert record was found for this flow — showing whatever
          correlated flow/protocol data is available below.
        </div>
      )}

      {/* Header + Actions */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex-1 min-w-0">
          <h1 className="text-2xl font-bold text-red-600 dark:text-red-400">
            {ev.alert?.signature || ev.event_type || "Forensic Event"}
          </h1>
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {ev.timestamp || "—"} • {ev.src_ip || "—"}:{ev.src_port || "—"} →{" "}
            {ev.dest_ip || "—"}:{ev.dest_port || "—"}
          </p>

          {anchor && (
            <div className="mt-3 max-w-md">
              <ThreatBar score={threatScore} />
            </div>
          )}
        </div>

        <div className="flex-shrink-0 space-x-2">
          <button
            onClick={() =>
              onClose
                ? onClose()
                : navigate("/alerts", { state: location.state || undefined })
            }
            className="px-3 py-2 bg-gray-200 dark:bg-gray-800 rounded hover:shadow"
          >
            {onClose ? "Close" : "Back"}
          </button>

          {ev.src_ip && ev.dest_ip && (
            <a
              href={`/api/extract-pcap?src=${encodeURIComponent(
                ev.src_ip
              )}&dest=${encodeURIComponent(ev.dest_ip)}`}
              className="px-3 py-2 bg-purple-600 text-white rounded hover:shadow"
            >
              Download PCAP
            </a>
          )}
        </div>
      </div>

      {/* Summary card */}
      {anchor && (
        <div className="bg-white dark:bg-[#0f172a] p-6 rounded-xl shadow">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <p className="text-sm text-gray-500">Signature</p>
              <p className="font-medium">{ev.alert?.signature || "—"}</p>
            </div>

            <div>
              <p className="text-sm text-gray-500">Category</p>
              <p className="font-medium">{ev.alert?.category || "—"}</p>
            </div>

            <div>
              <p className="text-sm text-gray-500">
                Detection Severity
                <span className="block text-xs text-gray-400 font-normal">
                  How Suricata classified this alert type — not the CVE's
                  real-world severity, see Threat Intel below
                </span>
              </p>
              <div className="flex flex-col gap-1">
                <span
                  className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-semibold w-fit"
                  style={{
                    color: STATUS_COLORS[riskLevel],
                    backgroundColor: `${STATUS_COLORS[riskLevel]}1a`,
                  }}
                >
                  {riskLevel} (rule severity {ev.alert?.severity ?? "—"})
                </span>
                <ActionNote action={ev.alert?.action} riskLevel={riskLevel} />
              </div>
            </div>
          </div>

          {/* quick meta row */}
          <div className="mt-4 flex flex-wrap gap-3">
            <Badge label="Event Type" value={ev.event_type} />
            <Badge label="App Protocol" value={appProto} />
            <Badge label="Proto" value={ev.proto || ev.protocol} />
            <Badge label="Flow ID" value={ev.flow_id} />
            <Badge label="Src" value={`${ev.src_ip}:${ev.src_port || "—"}`} />
            <Badge label="Dst" value={`${ev.dest_ip}:${ev.dest_port || "—"}`} />
          </div>

          {showThreatIntel && (
            <div className="mt-4">
              <p className="text-sm text-gray-500 mb-2">Threat Intel</p>
              <div className="flex flex-wrap gap-2">
                {cveIds.length > 0
                  ? cveIds.map((cveId) => (
                      <button
                        key={cveId}
                        onClick={() =>
                          runThreatIntel(cveId, cveId, ev.alert?.category)
                        }
                        className="px-3 py-2 bg-indigo-600 text-white rounded text-sm hover:shadow"
                        disabled={intelLoadingKey === cveId}
                      >
                        {intelLoadingKey === cveId
                          ? "Looking up…"
                          : `Look up ${cveId}`}
                      </button>
                    ))
                  : (
                      <button
                        onClick={() =>
                          runThreatIntel("category", null, ev.alert?.category)
                        }
                        className="px-3 py-2 bg-indigo-600 text-white rounded text-sm hover:shadow"
                        disabled={intelLoadingKey === "category"}
                      >
                        {intelLoadingKey === "category"
                          ? "Looking up…"
                          : "Look up ATT&CK mapping"}
                      </button>
                    )}
              </div>

              {(cveIds.length > 0 ? cveIds : ["category"])
                .filter((key) => openIntelKey === key && intelResults[key])
                .map((key) => (
                  <ThreatIntelPanel
                    key={key}
                    result={intelResults[key]}
                    detectionSeverity={riskLevel}
                  />
                ))}
            </div>
          )}

          {otherAlerts.length > 0 && (
            <div className="mt-4">
              <p className="text-sm text-gray-500 mb-2">
                Other alerts on this same flow ({otherAlerts.length})
              </p>
              <div className="space-y-1">
                {otherAlerts.map((a, i) => (
                  <div
                    key={i}
                    className="text-sm px-3 py-2 rounded bg-gray-50 dark:bg-gray-800 flex justify-between gap-3"
                  >
                    <span>{a.alert?.signature || "—"}</span>
                    <span className="text-gray-500">
                      severity {a.alert?.severity ?? "—"} •{" "}
                      {a.timestamp || "—"}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* GeoIP card with VT lookups */}
      <div className="bg-white dark:bg-[#0f172a] p-6 rounded-xl shadow">
        <h3 className="font-semibold mb-3">GeoIP & Reputation Check</h3>
        {geoInfo ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <GeoBlock
              side="Source"
              ip={ev.src_ip}
              geoInfo={geoInfo.src}
              onVtLookup={runVtIpLookup}
              vtResult={vtSrcResult}
              vtLoading={vtIpLoading}
            />
            <GeoBlock
              side="Destination"
              ip={ev.dest_ip}
              geoInfo={geoInfo.dest}
              onVtLookup={runVtIpLookup}
              vtResult={vtDestResult}
              vtLoading={vtIpLoading}
            />
          </div>
        ) : (
          <div className="text-gray-500">No GeoIP data available.</div>
        )}
      </div>

      {/* Tabs */}
      <div className="flex gap-3 overflow-x-auto pb-2">
        {visibleTabs.map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 rounded-lg font-medium whitespace-nowrap ${
              tab === t
                ? "bg-red-600 text-white"
                : "bg-gray-200 dark:bg-gray-700 dark:text-gray-300 text-gray-800"
            }`}
          >
            {t.toUpperCase()}
          </button>
        ))}
      </div>

      {/* Tab content */}
      <div className="bg-white dark:bg-[#0f172a] p-6 rounded-xl shadow space-y-4">
        {/* ALERT */}
        {tab === "alert" && anchor && (
          <div className="space-y-3">
            <Item label="Signature" value={ev.alert?.signature} />
            <Item label="Category" value={ev.alert?.category} />
            <Item label="Severity (rule priority)" value={ev.alert?.severity} />
            <Item label="Action" value={ev.alert?.action} />
            <Item
              label="Rule SID"
              value={ev.alert?.signature_id || ev.alert?.gid}
            />
            {ev.alert?.metadata && (
              <pre className="bg-black text-green-300 p-3 rounded max-h-[40vh] overflow-auto">
                {JSON.stringify(ev.alert.metadata, null, 2)}
              </pre>
            )}
          </div>
        )}

        {/* NETWORK / FLOW */}
        {tab === "network" && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <Item label="Src IP" value={ev.src_ip} />
              <Item label="Src Port" value={ev.src_port} />
              <Item label="Dst IP" value={ev.dest_ip} />
              <Item label="Dst Port" value={ev.dest_port} />
              <Item label="Proto" value={ev.proto || ev.protocol} />
              <Item label="App Protocol" value={appProto} />
              <Item label="State" value={flowSummary?.state} />
              <Item label="Reason" value={flowSummary?.reason} />
            </div>

            {flowSummary ? (
              <div className="mt-3 space-y-3">
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <Item
                    label="Pkts → Server"
                    value={flowSummary.pkts_toserver}
                  />
                  <Item
                    label="Pkts → Client"
                    value={flowSummary.pkts_toclient}
                  />
                  <Item
                    label="Bytes → Server"
                    value={flowSummary.bytes_toserver}
                  />
                  <Item
                    label="Bytes → Client"
                    value={flowSummary.bytes_toclient}
                  />
                </div>

                <div>
                  <h4 className="font-semibold mb-2">Timeline</h4>
                  <Timeline
                    start={flowSummary.start || ev.timestamp}
                    end={flowSummary.end || flowSummary.start || ev.timestamp}
                  />
                </div>

                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(flowSummary, null, 2)}
                </pre>
              </div>
            ) : (
              <NotAvailable message="No flow summary was correlated for this event (no flow_id match in eve.json)." />
            )}
          </>
        )}

        {/* HTTP */}
        {tab === "http" && (
          <>
            {httpObj ? (
              <>
                <Item label="Host" value={httpObj.hostname} />
                <Item label="URL" value={httpObj.url} />
                <Item label="Method" value={httpObj.http_method} />
                <Item label="Status" value={httpObj.status} />
                <Item label="User-Agent" value={httpObj.http_user_agent} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(httpObj, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as HTTP, but no correlated http log entry was found — the request/response may not have completed." />
            )}
          </>
        )}

        {/* TLS */}
        {tab === "tls" && (
          <>
            {tlsObj ? (
              <>
                <Item label="SNI" value={tlsObj.sni} />
                <Item label="Subject" value={tlsObj.subject} />
                <Item label="Issuer" value={tlsObj.issuerdn} />
                <Item label="Version" value={tlsObj.version} />
                <Item label="JA3" value={tlsObj.ja3?.hash} />
                <Item label="JA3S" value={tlsObj.ja3s?.hash} />
                <Item label="JA4" value={tlsObj.ja4} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(tlsObj, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as TLS, but no correlated tls log entry was found — likely a short-lived or one-sided connection (e.g. no ClientHello captured)." />
            )}
          </>
        )}

        {/* DNS */}
        {tab === "dns" && (
          <>
            {(correlated.dns || []).length > 0 ? (
              <div className="space-y-4">
                {correlated.dns.map((rec, i) => (
                  <div key={i} className="border-b border-gray-200 dark:border-gray-700 pb-3">
                    <Item label="Type" value={rec.dns?.type} />
                    <Item label="RCode" value={rec.dns?.rcode} />
                    <Item
                      label="Query"
                      value={rec.dns?.queries
                        ?.map((q) => `${q.rrname} (${q.rrtype})`)
                        .join(", ")}
                    />
                    {rec.dns?.answers?.length > 0 && (
                      <Item
                        label="Answers"
                        value={rec.dns.answers
                          .map((a) => a.rdata || a.rrname)
                          .join(", ")}
                      />
                    )}
                  </div>
                ))}
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(correlated.dns, null, 2)}
                </pre>
              </div>
            ) : (
              <NotAvailable message="No correlated DNS log entries for this flow." />
            )}
          </>
        )}

        {/* SSH */}
        {tab === "ssh" && (
          <>
            {(correlated.ssh || []).length > 0 ? (
              <>
                {correlated.ssh.map((rec, i) => (
                  <div key={i} className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-3">
                    <div>
                      <p className="text-sm text-gray-500 mb-1">Client</p>
                      <Item
                        label="Protocol Version"
                        value={rec.ssh?.client?.proto_version}
                      />
                      <Item
                        label="Software"
                        value={rec.ssh?.client?.software_version}
                      />
                    </div>
                    <div>
                      <p className="text-sm text-gray-500 mb-1">Server</p>
                      <Item
                        label="Protocol Version"
                        value={rec.ssh?.server?.proto_version}
                      />
                      <Item
                        label="Software"
                        value={rec.ssh?.server?.software_version}
                      />
                    </div>
                  </div>
                ))}
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(correlated.ssh, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as SSH, but no correlated ssh log entry was found — the banner exchange may not have completed." />
            )}
          </>
        )}

        {/* QUIC */}
        {tab === "quic" && (
          <>
            {(correlated.quic || []).length > 0 ? (
              <>
                <Item label="SNI" value={correlated.quic[0].quic?.sni} />
                <Item label="Version" value={correlated.quic[0].quic?.version} />
                <Item label="JA3" value={correlated.quic[0].quic?.ja3?.hash} />
                <Item label="JA4" value={correlated.quic[0].quic?.ja4} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(correlated.quic, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as QUIC, but no correlated quic log entry was found." />
            )}
          </>
        )}

        {/* DHCP */}
        {tab === "dhcp" && (
          <>
            {(correlated.dhcp || []).length > 0 ? (
              <>
                <Item label="Type" value={correlated.dhcp[0].dhcp?.dhcp_type} />
                <Item
                  label="Client MAC"
                  value={correlated.dhcp[0].dhcp?.client_mac}
                />
                <Item
                  label="Assigned IP"
                  value={correlated.dhcp[0].dhcp?.assigned_ip}
                />
                <Item label="Hostname" value={correlated.dhcp[0].dhcp?.hostname} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(correlated.dhcp, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as DHCP, but no correlated dhcp log entry was found." />
            )}
          </>
        )}

        {/* SNMP */}
        {tab === "snmp" && (
          <>
            {(correlated.snmp || []).length > 0 ? (
              <>
                <Item label="Version" value={correlated.snmp[0].snmp?.version} />
                <Item label="PDU Type" value={correlated.snmp[0].snmp?.pdu_type} />
                <Item label="Community" value={correlated.snmp[0].snmp?.community} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(correlated.snmp, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable message="This flow's application protocol was detected as SNMP, but no correlated snmp log entry was found." />
            )}
          </>
        )}

        {/* ANOMALY */}
        {tab === "anomaly" && (
          <>
            {(correlated.anomaly || []).length > 0 ? (
              <div className="space-y-3">
                <p className="text-sm text-gray-500">
                  Suricata flagged a parsing/protocol anomaly on this flow —
                  often the reason an alert like "wrong direction" or
                  "unable to match response" fired.
                </p>
                {correlated.anomaly.map((rec, i) => (
                  <div
                    key={i}
                    className="text-sm px-3 py-2 rounded bg-gray-50 dark:bg-gray-800"
                  >
                    <Item label="Type" value={rec.anomaly?.type} />
                    <Item label="Event" value={rec.anomaly?.event} />
                    <Item label="Layer" value={rec.anomaly?.layer} />
                  </div>
                ))}
              </div>
            ) : (
              <NotAvailable message="No anomaly records correlated for this flow." />
            )}
          </>
        )}

        {/* FILES */}
        {tab === "files" && (
          <>
            {fileItems.length > 0 ? (
              <div className="space-y-4">
                {fileItems.map((f, i) => (
                  <div
                    key={i}
                    className="border border-gray-200 dark:border-gray-700 rounded p-3 space-y-2"
                  >
                    <Item label="Filename" value={f.filename} />
                    <Item label="Size" value={f.size} />
                    <Item label="State" value={f.state} />
                    <Item label="Stored" value={String(!!f.stored)} />
                    <Item label="SHA256" value={f.sha256 || f.sha1 || "—"} />
                    {(f.sha256 || f.sha1) && (
                      <button
                        onClick={() => runVtLookup(f.sha256 || f.sha1)}
                        className="px-3 py-2 bg-blue-600 text-white rounded text-sm"
                        disabled={vtLoading && vtLoadingHash === (f.sha256 || f.sha1)}
                      >
                        {vtLoading && vtLoadingHash === (f.sha256 || f.sha1)
                          ? "Checking VT…"
                          : "VirusTotal Lookup"}
                      </button>
                    )}
                    {vtResult && vtResult.hash === (f.sha256 || f.sha1) && (
                      <div className="text-sm text-gray-700 dark:text-gray-300">
                        <strong>VT:</strong>{" "}
                        {vtResult?.data
                          ? `${
                              vtResult.data.attributes.last_analysis_stats
                                .malicious || 0
                            } detections`
                          : vtResult?.error || "no result"}
                      </div>
                    )}
                  </div>
                ))}
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(fileItems, null, 2)}
                </pre>
              </div>
            ) : (
              <NotAvailable message="No file data available for this event." />
            )}
          </>
        )}

        {/* PAYLOAD */}
        {tab === "payload" && (
          <>
            {ev.payload || ev.payload_hex ? (
              <pre className="bg-black text-green-300 p-3 rounded max-h-[60vh] overflow-auto whitespace-pre-wrap break-words">
                {ev.payload_hex || ev.payload}
              </pre>
            ) : (
              <NotAvailable message="No payload data available for this event." />
            )}
          </>
        )}

        {/* RAW JSON */}
        {tab === "json" && (
          <pre className="bg-black text-green-300 p-3 rounded max-h-[70vh] overflow-auto">
            {JSON.stringify(
              { matchConfidence, anchor, otherAlerts, correlated },
              null,
              2
            )}
          </pre>
        )}
      </div>
    </div>
  );
}

/* ---------- Helper components ---------- */

function Item({ label, value }) {
  return (
    <div>
      <p className="text-sm text-gray-500">{label}</p>
      <p className="font-medium text-gray-800 dark:text-gray-200">
        {value === undefined || value === null || value === "" ? "—" : String(value)}
      </p>
    </div>
  );
}

function NotAvailable({ message }) {
  return (
    <div className="text-gray-500">
      {message || "No data available for this section."}
    </div>
  );
}

function Badge({ label, value }) {
  return (
    <span className="px-3 py-1 rounded bg-gray-100 dark:bg-gray-800 border text-xs text-gray-700 dark:text-gray-300">
      <strong className="mr-1 text-xs text-gray-600 dark:text-gray-400">
        {label}:
      </strong>{" "}
      {value || "—"}
    </span>
  );
}

/* Explains what "action" actually means, and makes a severe-but-allowed
   alert visually stand out instead of reading as a neutral/safe status. */
function ActionNote({ action, riskLevel }) {
  const a = (action || "").toLowerCase();
  const severe = riskLevel === "CRITICAL" || riskLevel === "HIGH";

  if (!a) return null;

  if (a === "allowed") {
    return (
      <span
        className={`text-xs px-2 py-1 rounded w-fit ${
          severe
            ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300 font-semibold"
            : "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400"
        }`}
      >
        {severe ? "⚠ " : ""}Allowed — passively detected, not blocked (IDS
        mode has no drop capability)
      </span>
    );
  }

  if (a === "blocked" || a === "dropped") {
    return (
      <span className="text-xs px-2 py-1 rounded w-fit bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300">
        Blocked
      </span>
    );
  }

  return <span className="text-xs text-gray-500">{action}</span>;
}

/* Threat bar */
function ThreatBar({ score = 20 }) {
  const color =
    score > 70 ? "bg-red-600" : score > 40 ? "bg-orange-500" : "bg-blue-500";

  return (
    <div>
      <div className="flex items-center justify-between text-sm text-gray-600 dark:text-gray-300 mb-1">
        <div className="font-semibold">Detection Threat Score</div>
        <div>{score}/100</div>
      </div>
      <p className="text-xs text-gray-400 mb-2">
        Based on rule severity, frequency, and IP reputation — deliberately
        doesn't factor in a CVE's CVSS score, since that's a separate signal
        about the vulnerability, not this specific detection (see Threat
        Intel below if a CVE is involved).
      </p>

      <div className="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-3 overflow-hidden">
        <div className={`${color} h-3`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

const NON_ROUTABLE_LABELS = {
  private: "Private network (RFC1918) — not publicly routable",
  loopback: "Loopback address — not publicly routable",
  "link-local": "Link-local address — not publicly routable",
  reserved: "Reserved/broadcast address — not publicly routable",
  unresolved: "No public geolocation data found for this IP",
};

/* Geo block with VT lookup */
function GeoBlock({ side, ip, geoInfo, onVtLookup, vtResult, vtLoading }) {
  if (!ip) return null;

  const isSource = side === "Source";
  const malicious =
    vtResult?.data?.attributes?.last_analysis_stats?.malicious || 0;
  const suspicious =
    vtResult?.data?.attributes?.last_analysis_stats?.suspicious || 0;
  const reputation = vtResult?.data?.attributes?.reputation || 0;

  const geo = geoInfo?.geo || null;
  const reason = geoInfo?.reason || null;
  const lowConfidence = !!geoInfo?.lowConfidence;

  return (
    <div className="p-3 border rounded">
      <p className="text-xs text-gray-500">{side}</p>
      <p className="font-semibold">{ip}</p>
      {geo ? (
        <div className="text-sm text-gray-600 dark:text-gray-300 mt-2">
          <div>
            {geo.country || "—"} {geo.region && `• ${geo.region}`}
          </div>
          {lowConfidence ? (
            // MaxMind only knows the country here -- the city/coordinates
            // it returns are a fallback guess (often the literal center of
            // the country), not a real pinpoint. Showing them as if precise
            // is misleading, especially common for cloud/CDN IP ranges.
            <div className="text-xs text-amber-600 dark:text-amber-400">
              Approximate — city/coordinates unavailable (accuracy ~
              {geo.area || 1000}km)
            </div>
          ) : (
            <div className="text-xs text-gray-500">
              {geo.city || ""} {geo.ll ? `• ${geo.ll.join(",")}` : ""}
            </div>
          )}
        </div>
      ) : (
        <div className="text-sm text-gray-500 mt-2">
          {NON_ROUTABLE_LABELS[reason] || "No geo data"}
        </div>
      )}

      <button
        onClick={() => onVtLookup(ip, isSource)}
        disabled={vtLoading}
        className="mt-2 px-3 py-1 bg-blue-600 text-white text-xs rounded hover:bg-blue-700 disabled:bg-gray-400"
      >
        {vtLoading ? "Checking VT..." : "Check VirusTotal"}
      </button>

      {vtResult && (
        <div className="mt-2 p-2 bg-gray-50 dark:bg-gray-800 rounded text-xs">
          {vtResult?.data ? (
            <>
              <div className="font-semibold mb-1">VirusTotal Results:</div>
              {malicious > 0 && (
                <div className="text-red-600">
                  ⚠️ Malicious: {malicious} detections
                </div>
              )}
              {suspicious > 0 && (
                <div className="text-orange-600">
                  ⚠ Suspicious: {suspicious} detections
                </div>
              )}
              {malicious === 0 && suspicious === 0 && (
                <div className="text-green-600">✓ Clean</div>
              )}
              {reputation !== 0 && (
                <div className="text-gray-600 dark:text-gray-400">
                  Reputation: {reputation}
                </div>
              )}
            </>
          ) : (
            <div className="text-gray-500">
              {vtResult?.error || "No VT data"}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function attackTechniqueUrl(id) {
  const [base, sub] = id.split(".");
  return sub
    ? `https://attack.mitre.org/techniques/${base}/${sub}/`
    : `https://attack.mitre.org/techniques/${base}/`;
}

/* On-demand CVE / MITRE ATT&CK / exploit-availability panel.
   Renders whatever /api/threat-intel returned -- degrades field by field
   rather than all-or-nothing, since NVD lookups can partially fail while
   the category-based ATT&CK fallback still succeeds. */
// Rough ordering so a CVSS-vs-detection mismatch can be judged as "one
// measures the alert, the other measures the vulnerability" rather than a
// straight contradiction. Only the "CVSS rates it worse" direction gets
// called out -- that's the direction that actually risks under-triage (a
// passive detection of a serious vulnerability read as low-priority), while
// "CVSS rates it milder" isn't an operational problem worth a warning.
const SEVERITY_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

function ThreatIntelPanel({ result, detectionSeverity }) {
  if (!result) return null;

  const cvss = result.cvss;
  const attack = result.attack || [];
  const exploitRefs = result.references?.exploits || [];
  const patchRefs = [
    ...(result.references?.patches || []),
    ...(result.references?.advisories || []),
  ];

  const cvssRank = cvss?.severity ? SEVERITY_RANK[cvss.severity] : undefined;
  const detectionRank =
    detectionSeverity && SEVERITY_RANK[detectionSeverity] !== undefined
      ? SEVERITY_RANK[detectionSeverity]
      : undefined;
  const cvssRatesWorse =
    cvssRank !== undefined &&
    detectionRank !== undefined &&
    cvssRank > detectionRank;

  return (
    <div className="mt-3 p-4 rounded-lg bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 space-y-3 text-sm">
      {!result.ok && (
        <div className="text-amber-700 dark:text-amber-400">
          {result.error
            ? `CVE lookup failed (${result.error}) — showing what's available.`
            : "Lookup unavailable."}
        </div>
      )}

      {result.description && (
        <div>
          <p className="text-xs text-gray-500 mb-1">Description</p>
          <p className="text-gray-800 dark:text-gray-200">
            {result.description}
          </p>
        </div>
      )}

      {cvss && (
        <div>
          <p className="text-xs text-gray-500 mb-1">
            Vulnerability Severity (CVSS — how bad this CVE is if exploited)
          </p>
          <div className="flex items-center gap-2">
            <span
              className={`px-2 py-1 rounded text-xs font-semibold ${
                cvss.severity === "CRITICAL" || cvss.severity === "HIGH"
                  ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
                  : cvss.severity === "MEDIUM"
                  ? "bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-300"
                  : "bg-gray-200 text-gray-700 dark:bg-gray-700 dark:text-gray-300"
              }`}
            >
              CVSS {cvss.score ?? "—"} {cvss.severity || ""}
            </span>
            {cvss.vector && (
              <span className="text-xs text-gray-500">{cvss.vector}</span>
            )}
          </div>

          {cvssRatesWorse && (
            <div className="mt-2 px-3 py-2 rounded bg-amber-50 dark:bg-amber-900/30 border border-amber-300 dark:border-amber-700 text-amber-800 dark:text-amber-300 text-xs">
              This alert's Detection Severity ({detectionSeverity}) reflects
              how Suricata classified the alert itself — e.g. a passive
              version-banner detection, not an active exploit block — while
              the CVE it detected is independently rated CVSS{" "}
              {cvss.score ?? "—"} {cvss.severity}. Review is recommended even
              though the detection wasn't flagged as high-priority.
            </div>
          )}
        </div>
      )}

      <div>
        <p className="text-xs text-gray-500 mb-1">MITRE ATT&CK</p>
        {attack.length > 0 ? (
          <div className="flex flex-wrap gap-2">
            {attack.map((t) => (
              <a
                key={t.id}
                href={attackTechniqueUrl(t.id)}
                target="_blank"
                rel="noreferrer"
                className="px-2 py-1 rounded bg-purple-100 text-purple-800 dark:bg-purple-900/40 dark:text-purple-300 text-xs hover:shadow"
                title={
                  t.source === "cwe-capec"
                    ? `Mapped via ${t.via}`
                    : `Heuristic match via category "${t.via}"`
                }
              >
                {t.id} — {t.name}
                {t.source === "keyword-fallback" ? " (heuristic)" : ""}
              </a>
            ))}
          </div>
        ) : (
          <p className="text-gray-500">No known ATT&CK technique mapping.</p>
        )}
      </div>

      <div>
        <p className="text-xs text-gray-500 mb-1">Exploit availability</p>
        {exploitRefs.length > 0 && (
          <p className="text-red-600 dark:text-red-400 mb-1">
            ⚠ NVD references a public exploit for this CVE.
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          {(result.exploitLinks || []).map((url) => (
            <a
              key={url}
              href={url}
              target="_blank"
              rel="noreferrer"
              className="text-blue-600 dark:text-blue-400 underline text-xs"
            >
              {new URL(url).hostname}
            </a>
          ))}
        </div>
      </div>

      {patchRefs.length > 0 && (
        <div>
          <p className="text-xs text-gray-500 mb-1">Patches / advisories</p>
          <div className="space-y-1">
            {patchRefs.slice(0, 5).map((r) => (
              <a
                key={r.url}
                href={r.url}
                target="_blank"
                rel="noreferrer"
                className="block text-blue-600 dark:text-blue-400 underline text-xs truncate"
              >
                {r.url}
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* Very small timeline */
function Timeline({ start, end }) {
  const s = start ? String(start) : "—";
  const e = end ? String(end) : s;

  return (
    <div className="space-y-2">
      <div className="relative bg-gray-200 dark:bg-gray-700 h-2 rounded-full">
        <div
          className="absolute left-0 top-0 h-2 bg-green-500 rounded-full"
          style={{ width: "100%" }}
        />
      </div>

      <div className="flex justify-between text-xs text-gray-600 dark:text-gray-300">
        <span>{s}</span>
        <span>{e}</span>
      </div>
    </div>
  );
}
