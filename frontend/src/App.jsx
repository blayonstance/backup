import React, { useEffect, useState, useCallback } from "react";
import { Routes, Route, Navigate } from "react-router-dom";

import Navbar from "./components/Navbar";
import Sidebar from "./components/Sidebar";

import AlertsView from "./components/AlertView";
import FlowView from "./components/FlowView";
import HttpView from "./components/HttpView";
import DnsView from "./components/DnsView";
import TlsView from "./components/TlsView";
import StatsView from "./components/StatView";
import MdnsView from "./components/MdnsView";
import FileinfoView from "./components/FileinfoView";
import AnomalyView from "./components/AnomalyView";
import QuicView from "./components/QuicView";
import DhcpView from "./components/DhcpView";
import ForensicsDetails from "./components/ForensicsDetails";
import SnmpView from "./components/SnmpView";
import FastLogView from "./components/FastLogView";
import SearchView from "./components/SearchView";

import { fetchAllEvents } from "./components/lib/api";

export default function App() {
  const [loading, setLoading] = useState(false);
  const [events, setEvents] = useState({});
  const [dark, setDark] = useState(false);

  // Use useCallback to prevent unnecessary re-renders
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAllEvents();

      const buckets = {
        alert: [],
        flow: [],
        http: [],
        dns: [],
        tls: [],
        stats: [],
        ssh: [],
        fileinfo: [],
        anomaly: [],
        quic: [],
        dhcp: [],
        snmp: [],
        mdns: [],
        unknown: [],
      };

      (data || []).forEach((e) => {
        if (e && e.event_type && buckets[e.event_type]) {
          buckets[e.event_type].push(e);
        } else if (e && e.event_type) {
          buckets.unknown.push(e);
        }
      });

      setEvents(buckets);
      console.log("✅ Events loaded and categorized");
    } catch (err) {
      console.error("❌ Load error", err);
      setEvents({});
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Initial load
    load();

    // Auto-refresh every 30 seconds
    const interval = setInterval(load, 30000);

    return () => clearInterval(interval);
  }, [load]);

  return (
    <div
      className={`min-h-screen ${dark ? "dark bg-[#0b1220]" : "bg-gray-50"}`}
    >
      <Navbar
        onRefresh={load}
        onToggleDark={() => setDark((d) => !d)}
        dark={dark}
      />

      <div className="flex">
        <Sidebar />

        <main className="flex-1 p-6 overflow-y-auto h-[calc(100vh-120px)]">
          {loading && (
            <div className="fixed top-20 right-6 bg-blue-500 text-white px-4 py-2 rounded shadow-lg z-50">
              Loading events...
            </div>
          )}

          <Routes>
            <Route
              path="/alerts"
              element={
                <AlertsView events={events.alert || []} loading={loading} />
              }
            />

            <Route
              path="/flows"
              element={<FlowView events={events.flow || []} />}
            />
            <Route
              path="/http"
              element={<HttpView events={events.http || []} />}
            />
            <Route
              path="/dns"
              element={<DnsView events={events.dns || []} />}
            />
            <Route
              path="/tls"
              element={<TlsView events={events.tls || []} />}
            />
            <Route
              path="/statistics"
              element={<StatsView events={events.stats || []} />}
            />

            <Route
              path="/mdns"
              element={<MdnsView events={events.mdns || []} />}
            />

            <Route
              path="/fileinfo"
              element={<FileinfoView events={events.fileinfo || []} />}
            />

            <Route
              path="/anomaly"
              element={<AnomalyView events={events.anomaly || []} />}
            />

            <Route
              path="/quic"
              element={<QuicView events={events.quic || []} />}
            />

            <Route
              path="/dhcp"
              element={<DhcpView events={events.dhcp || []} />}
            />

            <Route
              path="/snmp"
              element={<SnmpView events={events.snmp || []} />}
            />
            <Route path="/forensics" element={<ForensicsDetails />} />

            <Route path="/fastlog" element={<FastLogView />} />

            <Route path="/search" element={<SearchView />} />

            <Route path="/" element={<Navigate to="/alerts" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
