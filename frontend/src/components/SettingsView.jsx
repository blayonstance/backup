import React, { useEffect, useState } from "react";
import { sendTestEmail } from "./lib/api";

export default function SettingsView() {
  const [loading, setLoading] = useState(true);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [digestIntervalMinutes, setDigestIntervalMinutes] = useState(15);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null); // { type: "ok" | "error", text }
  const [sendingTest, setSendingTest] = useState(false);
  const [testMessage, setTestMessage] = useState(null); // { type: "ok" | "error", text }

  useEffect(() => {
    async function load() {
      try {
        const res = await fetch("http://localhost:5000/api/admin/settings", {
          credentials: "include",
        });
        const data = await res.json();
        setUsername(data.username || "");
        setEmail(data.email || "");
        setDigestIntervalMinutes(data.digestIntervalMinutes ?? 15);
      } catch (e) {
        setMessage({ type: "error", text: "Failed to load settings" });
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  async function save() {
    setMessage(null);

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setMessage({ type: "error", text: "Invalid email address" });
      return;
    }
    const interval = Number(digestIntervalMinutes);
    if (!Number.isFinite(interval) || interval < 1 || interval > 1440) {
      setMessage({
        type: "error",
        text: "Digest interval must be between 1 and 1440 minutes",
      });
      return;
    }

    setSaving(true);
    try {
      const res = await fetch("http://localhost:5000/api/admin/settings", {
        method: "PUT",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, digestIntervalMinutes: interval }),
      });
      const data = await res.json();
      if (data.ok) {
        setMessage({ type: "ok", text: "Settings saved" });
      } else {
        setMessage({ type: "error", text: data.error || "Failed to save settings" });
      }
    } catch (e) {
      setMessage({ type: "error", text: "Connection error" });
    } finally {
      setSaving(false);
    }
  }

  async function sendTest() {
    setTestMessage(null);
    setSendingTest(true);
    try {
      const data = await sendTestEmail();
      if (data.ok) {
        setTestMessage({ type: "ok", text: `Sent to ${email} -- check your inbox` });
      } else {
        setTestMessage({ type: "error", text: data.error || "Failed to send test email" });
      }
    } finally {
      setSendingTest(false);
    }
  }

  if (loading) {
    return <div className="p-6 text-gray-500">Loading settings…</div>;
  }

  return (
    <div className="max-w-lg space-y-6">
      <h1 className="text-2xl font-bold text-[var(--text)]">Settings</h1>

      <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-5">
        <div>
          <label className="block text-sm mb-1 text-[var(--text-secondary)]">
            Admin username
          </label>
          <input
            value={username}
            disabled
            className="w-full py-2 px-3 rounded border border-[var(--border)] bg-[var(--bg)] text-[var(--text-secondary)]"
          />
        </div>

        <div>
          <label className="block text-sm mb-1 text-[var(--text-secondary)]">
            Notification email
          </label>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full py-2 px-3 rounded border border-[var(--border)] bg-[var(--bg)] text-[var(--text)]"
          />
          <p className="text-xs text-[var(--text-secondary)] mt-1">
            Medium-to-critical risk alerts are emailed here.
          </p>
        </div>

        <div>
          <label className="block text-sm mb-1 text-[var(--text-secondary)]">
            Digest interval (minutes)
          </label>
          <input
            type="number"
            min={1}
            max={1440}
            value={digestIntervalMinutes}
            onChange={(e) => setDigestIntervalMinutes(e.target.value)}
            className="w-full py-2 px-3 rounded border border-[var(--border)] bg-[var(--bg)] text-[var(--text)]"
          />
          <p className="text-xs text-[var(--text-secondary)] mt-1">
            MEDIUM/HIGH risk alerts are batched and emailed on this interval,
            grouped by signature. CRITICAL alerts always email instantly
            (with a 10-minute cooldown per repeating alert type).
          </p>
        </div>

        {message && (
          <div
            className={`text-sm px-3 py-2 rounded ${
              message.type === "ok"
                ? "bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300"
                : "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
            }`}
          >
            {message.text}
          </div>
        )}

        <button
          onClick={save}
          disabled={saving}
          className="px-4 py-2 bg-[var(--accent)] text-white rounded-md font-medium hover:opacity-90 disabled:opacity-50 transition"
        >
          {saving ? "Saving…" : "Save Settings"}
        </button>
      </div>

      <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-[var(--text)]">
            Test email alerts
          </h2>
          <p className="text-xs text-[var(--text-secondary)] mt-1">
            Sends one test email to the notification address above, using the
            same Gmail credentials as real alerts -- confirms the whole
            pipeline works without waiting for a real detection.
          </p>
        </div>

        {testMessage && (
          <div
            className={`text-sm px-3 py-2 rounded ${
              testMessage.type === "ok"
                ? "bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300"
                : "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
            }`}
          >
            {testMessage.text}
          </div>
        )}

        <button
          onClick={sendTest}
          disabled={sendingTest || !email}
          className="px-4 py-2 border border-[var(--border)] text-[var(--text)] rounded-md font-medium hover:bg-[var(--bg)] disabled:opacity-50 transition"
        >
          {sendingTest ? "Sending…" : "Send test email"}
        </button>
      </div>
    </div>
  );
}
