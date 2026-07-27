// mailer.js - Branded alert emails via Gmail SMTP (nodemailer + app
// password). Two templates: a single-alert instant email for CRITICAL
// alerts, and a grouped digest for MEDIUM/HIGH alerts batched over an
// interval (see alertMonitor.js for why -- a single repeated signature can
// fire thousands of times, so per-alert email would be unusable).

import nodemailer from "nodemailer";
import fs from "fs";

const LOGO_PATH = new URL("./assets/logo-badge.png", import.meta.url);
const PUBLIC_URL = process.env.PUBLIC_URL || "http://localhost:5173";

let transporter = null;
function getTransporter() {
  if (transporter) return transporter;
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) return null;
  transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: process.env.GMAIL_USER,
      pass: process.env.GMAIL_APP_PASSWORD,
    },
  });
  return transporter;
}

const RISK_COLORS = {
  CRITICAL: "#d03b3b",
  HIGH: "#d95f39",
  MEDIUM: "#c98500",
  LOW: "#0ca30c",
};

function forensicsLink({ signature, src_ip, dest_ip, flow_id, timestamp }) {
  const qs = new URLSearchParams({
    signature: signature || "",
    src: src_ip || "",
    dest: dest_ip || "",
  });
  if (flow_id) qs.set("flow_id", flow_id);
  if (timestamp) qs.set("timestamp", timestamp);
  return `${PUBLIC_URL}/forensics?${qs.toString()}`;
}

function emailShell(bodyHtml, heading) {
  return `
<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:640px;margin:0 auto;background:#0b1220;color:#e2e8f0;">
  <div style="padding:20px 24px;border-bottom:1px solid #1e293b;display:flex;align-items:center;">
    <table cellpadding="0" cellspacing="0" role="presentation"><tr>
      <td style="padding-right:12px;"><img src="cid:logo-badge" width="40" height="40" style="border-radius:9px;display:block;" alt="Suricata SOC"/></td>
      <td>
        <div style="font-size:16px;font-weight:600;color:#f1f5f9;line-height:1.2;">Suricata SOC</div>
        <div style="font-size:12px;color:#94a3b8;line-height:1.2;">Network Intrusion Detection</div>
      </td>
    </tr></table>
  </div>
  <div style="padding:24px;">
    <h2 style="margin:0 0 16px 0;font-size:18px;color:#f1f5f9;">${heading}</h2>
    ${bodyHtml}
  </div>
  <div style="padding:16px 24px;border-top:1px solid #1e293b;color:#64748b;font-size:11px;">
    Automated alert from your Suricata SOC dashboard. This is an IDS, not an IPS -- no action was taken automatically.
  </div>
</div>`.trim();
}

function alertRowHtml(ev, riskLevel, score) {
  const color = RISK_COLORS[riskLevel] || "#94a3b8";
  const sig = ev.alert?.signature || "Unknown signature";
  const link = forensicsLink({
    signature: ev.alert?.signature,
    src_ip: ev.src_ip,
    dest_ip: ev.dest_ip,
    flow_id: ev.flow_id,
    timestamp: ev.timestamp,
  });
  return `
  <div style="border:1px solid #1e293b;border-radius:8px;padding:14px 16px;margin-bottom:10px;">
    <div style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;color:#fff;background:${color};">${riskLevel} (${score})</div>
    <div style="margin-top:8px;font-size:14px;color:#f1f5f9;font-weight:600;">${sig}</div>
    <div style="margin-top:4px;font-size:12px;color:#94a3b8;">
      ${ev.timestamp || "—"} &middot; ${ev.src_ip || "—"}:${ev.src_port || "—"} &rarr; ${ev.dest_ip || "—"}:${ev.dest_port || "—"}
    </div>
    <a href="${link}" style="display:inline-block;margin-top:10px;font-size:12px;color:#3987e5;">View in forensics &rarr;</a>
  </div>`;
}

export function buildTestEmail() {
  const html = emailShell(
    `<p style="margin:0;font-size:14px;line-height:1.5;color:#cbd5e1;">
      This is a test email triggered from the Settings page. If it landed in
      your inbox, the Gmail app-password credentials and notification address
      are both working -- real CRITICAL alerts and MEDIUM/HIGH digests will
      reach you the same way.
    </p>`,
    "Test email"
  );
  return { subject: "Suricata SOC: test email", html };
}

export function buildCriticalAlertEmail(ev, score, riskLevel) {
  const html = emailShell(
    alertRowHtml(ev, riskLevel, score),
    "Critical alert detected"
  );
  return {
    subject: `[CRITICAL] ${ev.alert?.signature || "Suricata alert"}`,
    html,
  };
}

export function buildDigestEmail(groups) {
  const rows = groups
    .map(
      (g) => `
  <div style="border:1px solid #1e293b;border-radius:8px;padding:14px 16px;margin-bottom:10px;">
    <div style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;color:#fff;background:${
      RISK_COLORS[g.riskLevel] || "#94a3b8"
    };">${g.riskLevel}</div>
    <span style="margin-left:8px;font-size:11px;color:#64748b;">&times;${g.count}</span>
    <div style="margin-top:8px;font-size:14px;color:#f1f5f9;font-weight:600;">${g.signature}</div>
    <div style="margin-top:4px;font-size:12px;color:#94a3b8;">
      last seen ${g.lastSeen} &middot; e.g. ${g.example.src_ip || "—"} &rarr; ${g.example.dest_ip || "—"}
    </div>
    <a href="${forensicsLink(g.example)}" style="display:inline-block;margin-top:10px;font-size:12px;color:#3987e5;">View example in forensics &rarr;</a>
  </div>`
    )
    .join("");

  const html = emailShell(
    rows,
    `${groups.length} new alert${groups.length === 1 ? "" : "s"} (medium/high risk)`
  );
  return {
    subject: `Suricata SOC digest: ${groups.length} new alert${
      groups.length === 1 ? "" : "s"
    }`,
    html,
  };
}

export async function sendAlertEmail({ to, subject, html }) {
  const t = getTransporter();
  if (!t) {
    console.warn(
      "⚠️  mailer: GMAIL_USER/GMAIL_APP_PASSWORD not set — skipping email send"
    );
    return { ok: false, error: "Email not configured" };
  }
  if (!to) {
    console.warn("⚠️  mailer: no recipient email on admin account — skipping send");
    return { ok: false, error: "No recipient configured" };
  }

  try {
    const info = await t.sendMail({
      from: `"Suricata SOC Alerts" <${process.env.GMAIL_USER}>`,
      to,
      subject,
      html,
      attachments: [
        {
          filename: "logo-badge.png",
          content: fs.readFileSync(LOGO_PATH),
          cid: "logo-badge",
        },
      ],
    });
    return { ok: true, messageId: info.messageId };
  } catch (err) {
    console.error("❌ mailer: send failed:", err.message);
    return { ok: false, error: err.message };
  }
}
