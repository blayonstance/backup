import React from "react";
import { useNavigate, useLocation } from "react-router-dom";

const TABS = [
  { id: "alerts", label: "Alerts", route: "/alerts" },
  { id: "flows", label: "Flows", route: "/flows" },
  { id: "http", label: "HTTP", route: "/http" },
  { id: "dns", label: "DNS", route: "/dns" },
  { id: "tls", label: "TLS", route: "/tls" },
  { id: "statistics", label: "Statistics", route: "/statistics" },

  { id: "mdns", label: "mDNS", route: "/mdns" },
  { id: "fileinfo", label: "File Info", route: "/fileinfo" },
  { id: "anomaly", label: "Anomalies", route: "/anomaly" },
  { id: "quic", label: "QUIC", route: "/quic" },
  { id: "dhcp", label: "DHCP", route: "/dhcp" },
  { id: "snmp", label: "SNMP", route: "/snmp" },

  { id: "ssh", label: "SSH", route: "/ssh" },
];

export default function Sidebar() {
  const navigate = useNavigate();
  const location = useLocation();

  return (
    <div className="w-64 bg-white dark:bg-[#071029] border-r border-gray-200 dark:border-gray-800 p-4 h-[calc(100vh-120px)] overflow-y-auto">
      <div className="space-y-2">
        {TABS.map((t) => {
          const active = location.pathname === t.route;

          return (
            <button
              key={t.id}
              onClick={() => navigate(t.route)}
              className={`w-full text-left px-3 py-2 rounded font-medium transition ${
                active
                  ? "bg-red-50 dark:bg-red-900 text-red-700 dark:text-white"
                  : "text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-[#0d1733]"
              }`}
            >
              {t.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
