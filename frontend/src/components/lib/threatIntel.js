// Categories the backend's category-attack-map.json can actually resolve.
// Mirrors backend/data/category-attack-map.json's keys -- kept in sync by
// hand since it's a small, deliberately conservative list. Used only to
// decide whether to show the Threat Intel button when an alert has no CVE.
export const MAPPABLE_CATEGORIES = new Set([
  "Large Scale Information Leak",
  "Potential Corporate Privacy Violation",
  "Attempted Administrator Privilege Gain",
  "Successful Administrator Privilege Gain",
  "Attempted User Privilege Gain",
  "Successful User Privilege Gain",
  "Web Application Attack",
  "Attempted Denial of Service",
  "Detection of a Denial of Service Attack",
  "A Network Trojan was detected",
  "Malware Command and Control Activity Detected",
  "Domain Observed Used for C2 Detected",
  "Exploit Kit Activity Detected",
  "Crypto Currency Mining Activity Detected",
  "Attempted Login",
  "Default Login Attempt",
  "Suspicious Login Attempts",
  "SQL Injection",
]);

const CVE_PATTERN = /CVE[-_]\d{4}[-_]\d{4,}/gi;

// Suricata ET rules carry structured alert.metadata.cve (underscored, e.g.
// "CVE_2024_6409"). Fall back to scanning the signature text for rules that
// don't carry that metadata field.
export function extractCveIds(alert) {
  const found = new Set();
  for (const raw of alert?.metadata?.cve || []) {
    const id = String(raw).toUpperCase().replace(/_/g, "-");
    if (/^CVE-\d{4}-\d{4,}$/.test(id)) found.add(id);
  }
  if (found.size === 0 && alert?.signature) {
    for (const m of alert.signature.matchAll(CVE_PATTERN)) {
      found.add(m[0].toUpperCase().replace(/_/g, "-"));
    }
  }
  return [...found];
}

export function hasEnrichableThreatIntel(alert) {
  if (extractCveIds(alert).length > 0) return true;
  return MAPPABLE_CATEGORIES.has(alert?.category);
}
