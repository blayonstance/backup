import React, { useEffect, useState, useCallback } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import { RefreshCw } from "lucide-react";

import Navbar from "./components/Navbar";
import Sidebar from "./components/Sidebar";
import Login from "./components/Login";
import AdminSetup from "./components/AdminSetup";

import AlertsView from "./components/AlertView";
import ForensicsDetails from "./components/ForensicsDetails";
import FastLogView from "./components/FastLogView";
import SearchView from "./components/SearchView";
import SettingsView from "./components/SettingsView";

import { fetchAlertsPage } from "./components/lib/api";

// Overview stats/charts need the complete alert set to stay consistent with
// the deduplicated view (which already reflects every alert, not a window) --
// a 200-item cap here used to make the non-deduplicated severity/category
// breakdown look broken (undercounting against reality) purely because it
// was silently computed from the 200 most recent alerts instead of all of
// them. Alert-type events are a small fraction of eve.json's total volume
// (a few MB, not the 159MB+ full-file dump that caused the original OOM bug),
// so fetching all of them in one page is safe. The Messages tab table still
// pages small batches at a time via its own server fetches (see AlertsView.jsx)
// -- this constant only bounds the Overview tab's aggregate stats.
const ALL_ALERTS_FETCH_SIZE = 10000;

export default function App() {
  const [loading, setLoading] = useState(false);
  const [events, setEvents] = useState({});
  const [alertTotal, setAlertTotal] = useState(null);
  const [dark, setDark] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  // "checking" | "needs-setup" | "needs-login" | "authenticated"
  const [authStatus, setAuthStatus] = useState("checking");

  const checkAuth = useCallback(async () => {
    try {
      const existsRes = await fetch("http://localhost:5000/api/admin/exists", {
        credentials: "include",
      });
      const existsData = await existsRes.json();
      if (!existsData.exists) {
        setAuthStatus("needs-setup");
        return;
      }

      const sessionRes = await fetch("http://localhost:5000/api/session", {
        credentials: "include",
      });
      const sessionData = await sessionRes.json();
      setAuthStatus(sessionData.authenticated ? "authenticated" : "needs-login");
    } catch (e) {
      console.error("Auth check failed:", e);
      setAuthStatus("needs-login");
    }
  }, []);

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  async function handleLogout() {
    await fetch("http://localhost:5000/api/logout", {
      method: "POST",
      credentials: "include",
    });
    setAuthStatus("needs-login");
  }

  // Use useCallback to prevent unnecessary re-renders
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAlertsPage({
        page: 1,
        pageSize: ALL_ALERTS_FETCH_SIZE,
      });
      setEvents({ alert: data?.alerts || [] });
      setAlertTotal(data?.total ?? null);
      console.log(`✅ Loaded ${data?.alerts?.length ?? 0} of ${data?.total ?? "?"} alerts`);
    } catch (err) {
      console.error("❌ Load error", err);
      setEvents({ alert: [] });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (authStatus !== "authenticated") return;

    // Initial load
    load();

    // Auto-refresh every 30 seconds
    const interval = setInterval(load, 30000);

    return () => clearInterval(interval);
  }, [authStatus, load]);

  if (authStatus === "checking") {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-[#0b1220] text-gray-500 dark:text-gray-400">
        Loading…
      </div>
    );
  }

  if (authStatus === "needs-setup") {
    return <AdminSetup onCreated={checkAuth} />;
  }

  if (authStatus === "needs-login") {
    return <Login onLogin={checkAuth} />;
  }

  return (
    <div className={`min-h-screen bg-[var(--bg)] ${dark ? "dark" : ""}`}>
      <Navbar
        onRefresh={load}
        onToggleDark={() => setDark((d) => !d)}
        dark={dark}
        onLogout={handleLogout}
        onMenuClick={() => setSidebarOpen((o) => !o)}
      />

      <div className="flex">
        <Sidebar
          open={sidebarOpen}
          onClose={() => setSidebarOpen(false)}
          counts={{ alerts: alertTotal }}
        />

        <main className="flex-1 min-w-0 p-4 sm:p-6 overflow-y-auto h-[calc(100vh-64px)]">
          {loading && (
            <div className="fixed top-4 right-6 flex items-center gap-2 bg-[var(--card)] border border-[var(--border)] text-[var(--text)] px-4 py-2 rounded-md shadow-lg z-50 text-sm">
              <RefreshCw className="w-4 h-4 animate-spin text-[var(--accent)]" />
              Loading events…
            </div>
          )}

          <Routes>
            <Route
              path="/alerts"
              element={
                <AlertsView
                  events={events.alert || []}
                  loading={loading}
                  dark={dark}
                />
              }
            />

            <Route
              path="/forensics"
              element={<ForensicsDetails dark={dark} />}
            />

            <Route path="/fastlog" element={<FastLogView />} />

            <Route path="/search" element={<SearchView />} />

            <Route path="/settings" element={<SettingsView />} />

            <Route path="/" element={<Navigate to="/alerts" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
