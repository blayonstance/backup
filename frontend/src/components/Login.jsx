import React, { useState } from "react";

export default function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");

  async function submit() {
    try {
      const res = await fetch("http://localhost:5000/api/login", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (data.ok) onLogin(true);
      else setErr("Invalid credentials");
    } catch (e) {
      setErr("Connection error");
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-[#0b1220]">
      <div className="bg-white dark:bg-[#071029] shadow-md rounded px-8 pt-6 pb-8 w-full max-w-md">
        <h2 className="text-2xl mb-4 text-center font-bold dark:text-white">
          Admin Login
        </h2>
        {err && <div className="text-red-500 mb-3 text-sm">{err}</div>}
        <div className="mb-4">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Username
          </label>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyPress={(e) => e.key === "Enter" && submit()}
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
        </div>
        <div className="mb-6">
          <label className="block text-sm mb-1 dark:text-gray-300">
            Password
          </label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyPress={(e) => e.key === "Enter" && submit()}
            className="shadow border rounded w-full py-2 px-3 dark:bg-gray-800 dark:border-gray-700 dark:text-white"
          />
        </div>
        <button
          onClick={submit}
          className="w-full bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-4 rounded"
        >
          Sign In
        </button>
      </div>
    </div>
  );
}
