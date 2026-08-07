import React, { useState } from "react";

export default function AdminSetup({ onCreated }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [email, setEmail] = useState("");
  const [err, setErr] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit() {
    setErr("");
    if (!username || !password || !email) {
      setErr("All fields are required");
      return;
    }
    if (password.length < 8) {
      setErr("Password must be at least 8 characters");
      return;
    }
    if (password !== confirmPassword) {
      setErr("Passwords don't match");
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch("http://localhost:5000/api/admin/setup", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, email }),
      });
      const data = await res.json();
      if (data.ok) {
        onCreated();
      } else {
        setErr(data.error || "Failed to create admin account");
      }
    } catch (e) {
      setErr("Connection error");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-[#0b1220]">
      <div className="bg-white dark:bg-[#071029] shadow-md rounded px-8 pt-6 pb-8 w-full max-w-md">
        <h2 className="text-2xl mb-1 text-center font-bold dark:text-white">
          Create Admin Account
        </h2>
        <p className="text-sm text-gray-500 dark:text-gray-400 text-center mb-4">
          This is a one-time setup for this dashboard.
        </p>
        {err && <div className="text-red-500 mb-3 text-sm">{err}</div>}

        <div className="mb-4">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Username
          </label>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
        </div>

        <div className="mb-4">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Notification email
          </label>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="where should critical alerts go?"
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
          <p className="text-xs text-gray-500 mt-1">
            Medium-to-critical security alerts get emailed here. Changeable
            later in settings.
          </p>
        </div>

        <div className="mb-4">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Password
          </label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
        </div>

        <div className="mb-6">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Confirm password
          </label>
          <input
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            onKeyPress={(e) => e.key === "Enter" && submit()}
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
        </div>

        <button
          onClick={submit}
          disabled={submitting}
          className="w-full bg-blue-600 hover:bg-blue-700 disabled:bg-gray-400 text-white font-bold py-2 px-4 rounded"
        >
          {submitting ? "Creating…" : "Create Account"}
        </button>
      </div>
    </div>
  );
}
