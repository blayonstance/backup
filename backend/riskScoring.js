// riskScoring.js - Backend copy of the risk scoring math in
// frontend/src/components/lib/severity.js (calculateRiskScore/getRiskLevel).
// Kept separate because the frontend module also imports lucide-react icons
// for UI display, which don't belong in the backend. If the scoring math
// changes, update both copies -- this one intentionally has zero UI concerns.

export function calculateRiskScore(event) {
  const severity = event?.alert?.severity ?? 3;
  const sig = event?.alert?.signature?.toLowerCase() || "";

  let impact = 0.5;
  if (sig.includes("trojan") || sig.includes("malware")) impact = 0.9;
  else if (sig.includes("brute") || sig.includes("exploit")) impact = 0.8;
  else if (sig.includes("scan")) impact = 0.4;
  else if (sig.includes("suspicious")) impact = 0.6;

  const severityWeight = severity === 1 ? 1.0 : severity === 2 ? 0.7 : 0.4;
  const confidence = 0.85;

  return Math.min(Math.round(severityWeight * impact * confidence * 100), 100);
}

export function getRiskLevel(score) {
  if (score >= 76) return "CRITICAL";
  if (score >= 51) return "HIGH";
  if (score >= 21) return "MEDIUM";
  return "LOW";
}
