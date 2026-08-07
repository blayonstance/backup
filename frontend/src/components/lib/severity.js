// severity.js - Shared severity scoring/labeling so AlertView and
// ForensicsDetails agree on what a given alert's severity means.
//
// Suricata's alert.severity is priority-style: 1 = highest, 3 = lowest
// (see classification.config — e.g. attempted-admin is priority 1,
// not-suspicious is priority 3). calculateRiskScore/getRiskLevel weight
// severity 1 highest and severity 3 lowest accordingly.

import { ShieldAlert, AlertTriangle, AlertOctagon, Info } from "lucide-react";

export const STATUS_COLORS_LIGHT = {
  CRITICAL: "#d03b3b",
  HIGH: "#d95f39",
  MEDIUM: "#c98500",
  LOW: "#0ca30c",
};

export const STATUS_COLORS_DARK = {
  CRITICAL: "#e66767",
  HIGH: "#ec835a",
  MEDIUM: "#fab219",
  LOW: "#0ca30c",
};

export const STATUS_ICON = {
  CRITICAL: AlertOctagon,
  HIGH: AlertTriangle,
  MEDIUM: ShieldAlert,
  LOW: Info,
};

// alert.metadata.signature_severity, when present, is the rule authors' own
// impact rating (e.g. an actual CVE-2014-6271 exploit attempt is "Major",
// a passive vulnerable-version banner notice is "Informational") -- far more
// reliable than guessing impact from keywords in the free-text signature,
// which can't tell an active exploit attempt from a passive info notice if
// neither happens to contain a word like "exploit". Must match backend's
// getImpactScore in server.js so the raw and deduplicated views agree.
const SIGNATURE_SEVERITY_IMPACT = {
  critical: 1.0,
  major: 0.9,
  moderate: 0.6,
  minor: 0.35,
  informational: 0.2,
};

function getImpactScore(sig, metadata) {
  const sigSeverity = metadata?.signature_severity?.[0]?.toLowerCase();
  if (sigSeverity && sigSeverity in SIGNATURE_SEVERITY_IMPACT) {
    return SIGNATURE_SEVERITY_IMPACT[sigSeverity];
  }

  if (sig.includes("trojan") || sig.includes("malware")) return 0.9;
  if (sig.includes("brute") || sig.includes("exploit")) return 0.8;
  if (sig.includes("scan")) return 0.4;
  if (sig.includes("suspicious")) return 0.6;
  return 0.5;
}

export function calculateRiskScore(event) {
  const severity = event?.alert?.severity ?? 3;
  const sig = event?.alert?.signature?.toLowerCase() || "";
  const metadata = event?.alert?.metadata;

  const impact = getImpactScore(sig, metadata);
  const severityWeight = severity === 1 ? 1.0 : severity === 2 ? 0.7 : 0.4;
  const confidence = 0.85;

  let riskScore = severityWeight * impact * confidence * 100;

  // A CISA_KEV tag means CISA has confirmed active exploitation in the
  // wild -- an unambiguous critical signal on its own.
  const tags = (metadata?.tag || []).map((t) => t.toLowerCase());
  if (tags.includes("cisa_kev")) riskScore = Math.max(riskScore, 90);

  return Math.min(Math.round(riskScore), 100);
}

export function getRiskLevel(score) {
  if (score >= 76) return "CRITICAL";
  if (score >= 51) return "HIGH";
  if (score >= 21) return "MEDIUM";
  return "LOW";
}
