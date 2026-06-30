import React, { useEffect, useState, useMemo } from "react";
import { useLocation, useNavigate } from "react-router-dom";

/**
 * ForensicsDetails.jsx
 * - Fetches correlated eve.json records from /api/forensics
 * - Shows summary, tabs (alert, network, http, tls, dns, fileinfo, payload, json)
 * - GeoIP lookup via /api/geoip
 * - VirusTotal lookup via /api/vt-lookup (backend must call VT)
 * - PCAP extraction link to /api/extract-pcap
 * - Threat score (computed with lightweight heuristics + VT result)
 * - Timeline visualization for flows
 *
 * Requires backend routes:
 * - GET /api/forensics?signature=...&src=...&dest=...
 * - GET /api/geoip?ip=...
 * - GET /api/vt-lookup?hash=...
 * - GET /api/vt-lookup?ip=...
 * - GET /api/extract-pcap?src=...&dest=...
 *
 * Uses fetch(..., { credentials: "include" })
 */

export default function ForensicsDetails() {
  const location = useLocation();
  const navigate = useNavigate();
  const [records, setRecords] = useState(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState("alert");
  const [geoInfo, setGeoInfo] = useState(null);
  const [vtResult, setVtResult] = useState(null);
  const [vtLoading, setVtLoading] = useState(false);
  const [error, setError] = useState(null);

  // New state for IP VT lookups
  const [vtSrcResult, setVtSrcResult] = useState(null);
  const [vtDestResult, setVtDestResult] = useState(null);
  const [vtIpLoading, setVtIpLoading] = useState(false);

  // parse query params
  const params = useMemo(
    () => new URLSearchParams(location.search),
    [location.search]
  );
  const qSignature = params.get("signature") || "";
  const qSrc = params.get("src") || "";
  const qDest = params.get("dest") || "";

  useEffect(() => {
    async function fetchForensics() {
      setLoading(true);
      setError(null);
      try {
        const resp = await fetch(
          `/api/forensics?signature=${encodeURIComponent(
            qSignature
          )}&src=${encodeURIComponent(qSrc)}&dest=${encodeURIComponent(qDest)}`,
          { credentials: "include" }
        );

        if (!resp.ok) {
          throw new Error(`Server responded ${resp.status}`);
        }

        const json = await resp.json();
        setRecords(Array.isArray(json) ? json : []);
      } catch (e) {
        console.error("Forensics fetch error:", e);
        setError(e.message || "Failed to fetch forensics");
        setRecords([]);
      } finally {
        setLoading(false);
      }
    }

    fetchForensics();
  }, [qSignature, qSrc, qDest]);

  // GeoIP lookup for both src and dest (runs when records available or src/dest changed)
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
          src: a?.geo || null,
          dest: b?.geo || null,
        });
      } catch (e) {
        console.error("GeoIP error:", e.message);
        setGeoInfo(null);
      }
    }

    fetchGeo();
  }, [qSrc, qDest, records]);

  // Pick the main event to display (first matched record)
  const ev = records && records.length > 0 ? records[0] : null;

  // compute a lightweight local threat score using vtResult + event severity + heuristics
  function computeLocalThreatScore(event, vt, vtSrc, vtDest) {
    let score = 0;
    try {
      const sev = Number(event?.alert?.severity || 0);
      if (sev >= 3) score += 35;
      else if (sev === 2) score += 15;
      else if (sev === 1) score += 8;

      // IP reputation heuristics (example CIDR prefixes)
      const suspiciousPrefixes = ["185.", "45.67.", "103."];
      if (
        event?.src_ip &&
        suspiciousPrefixes.some((p) => event.src_ip.startsWith(p))
      )
        score += 20;
      if (
        event?.dest_ip &&
        suspiciousPrefixes.some((p) => event.dest_ip.startsWith(p))
      )
        score += 10;

      // VT File: if provided, add weight by malicious detections
      const malCount = Number(
        vt?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      if (malCount > 0) {
        score += Math.min(40, malCount * 4);
      }

      // VT Source IP: check for malicious/suspicious
      const srcMalicious = Number(
        vtSrc?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      const srcSuspicious = Number(
        vtSrc?.data?.attributes?.last_analysis_stats?.suspicious || 0
      );
      if (srcMalicious > 0) score += Math.min(30, srcMalicious * 3);
      if (srcSuspicious > 0) score += Math.min(15, srcSuspicious * 2);

      // VT Dest IP: check for malicious/suspicious
      const destMalicious = Number(
        vtDest?.data?.attributes?.last_analysis_stats?.malicious || 0
      );
      const destSuspicious = Number(
        vtDest?.data?.attributes?.last_analysis_stats?.suspicious || 0
      );
      if (destMalicious > 0) score += Math.min(25, destMalicious * 3);
      if (destSuspicious > 0) score += Math.min(10, destSuspicious * 2);

      // flow size indicator
      const bytes =
        Number(event?.flow?.bytes_toclient || 0) +
        Number(event?.flow?.bytes_toserver || 0);
      if (bytes > 1000000) score += 10;
      else if (bytes > 100000) score += 5;

      return Math.min(100, Math.round(score));
    } catch (e) {
      return 20;
    }
  }

  // call VT lookup for file hashes (backend will proxy and use your key)
  async function runVtLookup(hash) {
    if (!hash) return;
    setVtLoading(true);
    setVtResult(null);
    try {
      const res = await fetch(
        `/api/vt-lookup?hash=${encodeURIComponent(hash)}`,
        { credentials: "include" }
      );
      const j = await res.json();
      setVtResult(j);
    } catch (e) {
      console.error("VT lookup error:", e);
      setVtResult({ ok: false, error: e.message });
    } finally {
      setVtLoading(false);
    }
  }

  // call VT lookup for IP addresses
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

  // UI helpers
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

  if (!ev)
    return (
      <div className="p-8 text-gray-500">
        No forensic record found. Try a broader search in the Search page or
        view the Fast Log.
      </div>
    );

  const threatScore = computeLocalThreatScore(
    ev,
    vtResult,
    vtSrcResult,
    vtDestResult
  );

  return (
    <div className="space-y-6">
      {/* Header + Actions */}
      <div className="flex items-start justify-between gap-4">
        <div className="flex-1">
          <h1 className="text-2xl font-bold text-red-600 dark:text-red-400">
            {ev.alert?.signature || ev.event_type || "Forensic Event"}
          </h1>
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {ev.timestamp || "—"} • {ev.src_ip || "—"}:{ev.src_port || "—"} →{" "}
            {ev.dest_ip || "—"}:{ev.dest_port || "—"}
          </p>

          {/* Threat bar */}
          <div className="mt-3 max-w-md">
            <ThreatBar score={threatScore} />
          </div>
        </div>

        <div className="flex-shrink-0 space-x-2">
          <button
            onClick={() => navigate(-1)}
            className="px-3 py-2 bg-gray-200 dark:bg-gray-800 rounded hover:shadow"
          >
            Back
          </button>

          {/* PCAP download if IPs present */}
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
            <p className="text-sm text-gray-500">Severity</p>
            <p className="inline-flex items-center gap-2">
              <span
                className={`px-2 py-1 rounded text-white ${
                  (ev.alert?.severity || 0) >= 3
                    ? "bg-red-600"
                    : ev.alert?.severity === 2
                    ? "bg-orange-500"
                    : "bg-blue-500"
                }`}
              >
                {ev.alert?.severity ?? "—"}
              </span>
              <span className="text-sm text-gray-600 dark:text-gray-300">
                {ev.alert?.action || "—"}
              </span>
            </p>
          </div>
        </div>

        {/* quick meta row */}
        <div className="mt-4 flex flex-wrap gap-3">
          <Badge label="Event Type" value={ev.event_type} />
          <Badge label="Protocol" value={ev.proto || ev.protocol} />
          <Badge label="Flow ID" value={ev.flow_id || ev.flow?.id} />
          <Badge label="Src" value={`${ev.src_ip}:${ev.src_port || "—"}`} />
          <Badge label="Dst" value={`${ev.dest_ip}:${ev.dest_port || "—"}`} />
        </div>
      </div>

      {/* GeoIP card with VT lookups */}
      <div className="bg-white dark:bg-[#0f172a] p-6 rounded-xl shadow">
        <h3 className="font-semibold mb-3">GeoIP & Reputation Check</h3>
        {geoInfo ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <GeoBlock
              side="Source"
              ip={ev.src_ip}
              geo={geoInfo.src}
              onVtLookup={runVtIpLookup}
              vtResult={vtSrcResult}
              vtLoading={vtIpLoading}
            />
            <GeoBlock
              side="Destination"
              ip={ev.dest_ip}
              geo={geoInfo.dest}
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
        {[
          "alert",
          "network",
          "http",
          "tls",
          "dns",
          "fileinfo",
          "payload",
          "json",
        ].map((t) => (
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
        {tab === "alert" && (
          <div className="space-y-3">
            <Item label="Signature" value={ev.alert?.signature} />
            <Item label="Category" value={ev.alert?.category} />
            <Item label="Severity" value={ev.alert?.severity} />
            <Item label="Action" value={ev.alert?.action} />
            <Item
              label="Rule SID"
              value={ev.alert?.signature_id || ev.alert?.gid}
            />
            {/* metadata */}
            {ev.alert?.metadata && (
              <pre className="bg-black text-green-300 p-3 rounded max-h-[40vh] overflow-auto">
                {JSON.stringify(ev.alert.metadata, null, 2)}
              </pre>
            )}
          </div>
        )}

        {/* NETWORK */}
        {tab === "network" && (
          <>
            <Item label="Src IP" value={ev.src_ip} />
            <Item label="Src Port" value={ev.src_port} />
            <Item label="Dst IP" value={ev.dest_ip} />
            <Item label="Dst Port" value={ev.dest_port} />
            <Item label="Proto" value={ev.proto || ev.protocol} />

            {ev.flow ? (
              <div className="mt-3 space-y-2">
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(ev.flow, null, 2)}
                </pre>
                <div>
                  <h4 className="font-semibold mb-2">Timeline</h4>
                  <Timeline
                    start={ev.flow?.start || ev.timestamp}
                    end={ev.flow?.end || ev.timestamp}
                  />
                </div>
              </div>
            ) : (
              <NotAvailable />
            )}
          </>
        )}

        {/* HTTP */}
        {tab === "http" && (
          <>
            {ev.http ? (
              <>
                <Item label="Host" value={ev.http.hostname} />
                <Item label="URL" value={ev.http.url} />
                <Item label="Method" value={ev.http.http_method} />
                <Item label="User-Agent" value={ev.http.http_user_agent} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(ev.http, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable />
            )}
          </>
        )}

        {/* TLS */}
        {tab === "tls" && (
          <>
            {ev.tls ? (
              <>
                <Item label="SNI" value={ev.tls.sni} />
                <Item label="JA3" value={ev.tls.ja3} />
                <Item label="Version" value={ev.tls.version} />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(ev.tls, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable />
            )}
          </>
        )}

        {/* DNS */}
        {tab === "dns" && (
          <>
            {ev.dns ? (
              <>
                <Item
                  label="Query"
                  value={
                    ev.dns.query?.rrname || ev.dns.query?.name || ev.dns.rrname
                  }
                />
                <Item
                  label="Type"
                  value={ev.dns.type || (ev.dns.query && ev.dns.query.type)}
                />
                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(ev.dns, null, 2)}
                </pre>
              </>
            ) : (
              <NotAvailable />
            )}
          </>
        )}

        {/* FILEINFO + VT lookup */}
        {tab === "fileinfo" && (
          <>
            {ev.fileinfo ? (
              <div className="space-y-3">
                <Item
                  label="Filename"
                  value={ev.fileinfo.filename || ev.fileinfo.name}
                />
                <Item
                  label="MIME"
                  value={ev.fileinfo.mimetype || ev.fileinfo.mime}
                />
                <Item
                  label="SHA256"
                  value={ev.fileinfo.sha256 || ev.fileinfo.sha1 || "—"}
                />
                <div className="flex gap-3 items-center">
                  <button
                    onClick={() =>
                      runVtLookup(ev.fileinfo.sha256 || ev.fileinfo.sha1)
                    }
                    className="px-3 py-2 bg-blue-600 text-white rounded"
                    disabled={vtLoading}
                  >
                    {vtLoading ? "Checking VT…" : "VirusTotal Lookup"}
                  </button>

                  {vtResult && (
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

                <pre className="bg-black text-green-300 p-3 rounded max-h-[36vh] overflow-auto">
                  {JSON.stringify(ev.fileinfo, null, 2)}
                </pre>
              </div>
            ) : (
              <NotAvailable />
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
              <NotAvailable />
            )}
          </>
        )}

        {/* RAW JSON */}
        {tab === "json" && (
          <pre className="bg-black text-green-300 p-3 rounded max-h-[70vh] overflow-auto">
            {JSON.stringify(ev, null, 2)}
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
        {value || "—"}
      </p>
    </div>
  );
}

function NotAvailable() {
  return (
    <div className="text-gray-500">No data available for this section.</div>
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

/* Threat bar */
function ThreatBar({ score = 20 }) {
  const color =
    score > 70 ? "bg-red-600" : score > 40 ? "bg-orange-500" : "bg-blue-500";

  return (
    <div>
      <div className="flex items-center justify-between text-sm text-gray-600 dark:text-gray-300 mb-2">
        <div className="font-semibold">Threat Score</div>
        <div>{score}/100</div>
      </div>

      <div className="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-3 overflow-hidden">
        <div className={`${color} h-3`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

/* Geo block with VT lookup */
function GeoBlock({ side, ip, geo, onVtLookup, vtResult, vtLoading }) {
  if (!ip) return null;

  const isSource = side === "Source";
  const malicious =
    vtResult?.data?.attributes?.last_analysis_stats?.malicious || 0;
  const suspicious =
    vtResult?.data?.attributes?.last_analysis_stats?.suspicious || 0;
  const reputation = vtResult?.data?.attributes?.reputation || 0;

  return (
    <div className="p-3 border rounded">
      <p className="text-xs text-gray-500">{side}</p>
      <p className="font-semibold">{ip}</p>
      {geo ? (
        <div className="text-sm text-gray-600 dark:text-gray-300 mt-2">
          <div>
            {geo.country || "—"} {geo.region && `• ${geo.region}`}
          </div>
          <div className="text-xs text-gray-500">
            {geo.city || ""} {geo.ll ? `• ${geo.ll.join(",")}` : ""}
          </div>
        </div>
      ) : (
        <div className="text-sm text-gray-500 mt-2">No geo data</div>
      )}

      {/* VT Lookup Button */}
      <button
        onClick={() => onVtLookup(ip, isSource)}
        disabled={vtLoading}
        className="mt-2 px-3 py-1 bg-blue-600 text-white text-xs rounded hover:bg-blue-700 disabled:bg-gray-400"
      >
        {vtLoading ? "Checking VT..." : "Check VirusTotal"}
      </button>

      {/* VT Results */}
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

/* Very small timeline */
function Timeline({ start, end }) {
  // attempt to format times; if start/end are strings keep them
  const s = start ? String(start) : "—";
  const e = end ? String(end) : s;

  return (
    <div className="space-y-2">
      <div className="relative bg-gray-200 dark:bg-gray-700 h-2 rounded-full">
        {/* For now show filled bar full length; could be improved to show relative durations */}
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
