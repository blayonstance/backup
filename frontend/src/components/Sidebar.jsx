import React from "react";
import { useNavigate, useLocation } from "react-router-dom";

// Lean two-group rail (2026-07 redesign): protocol event types are reached
// through search facets rather than one nav entry per view, so the rail only
// lists real, routed pages. Anomaly/Stats/Search stay out until their views
// are actual pages instead of raw-JSON stubs.
const GROUPS = [
  {
    label: "Explore",
    tabs: [
      { id: "alerts", label: "Alerts", route: "/alerts", countKey: "alerts" },
      { id: "fastlog", label: "Fast log", route: "/fastlog" },
    ],
  },
  {
    label: "System",
    tabs: [{ id: "settings", label: "Settings", route: "/settings" }],
  },
];

export default function Sidebar({ open = false, onClose, counts = {} }) {
  const navigate = useNavigate();
  const location = useLocation();

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 bg-black/50 z-40 md:hidden"
          onClick={onClose}
        />
      )}

      <div
        className={`fixed md:static left-0 top-16 md:top-0 z-50 w-56 bg-[var(--card)] border-r border-[var(--border)] p-3 h-[calc(100vh-64px)] overflow-y-auto transition-transform duration-200 ease-in-out ${
          open ? "translate-x-0" : "-translate-x-full"
        } md:translate-x-0`}
      >
        {GROUPS.map((group) => (
          <div key={group.label} className="mb-5">
            <h4 className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-[var(--text-muted)] font-mono-data">
              {group.label}
            </h4>
            <div className="space-y-1">
              {group.tabs.map((t) => {
                const active = location.pathname === t.route;
                const count = t.countKey ? counts[t.countKey] : undefined;

                return (
                  <button
                    key={t.id}
                    onClick={() => {
                      navigate(t.route);
                      onClose?.();
                    }}
                    className={`w-full flex items-center justify-between gap-2 text-left px-3 py-2 rounded-md text-sm font-medium transition ${
                      active
                        ? "bg-[var(--accent)]/10 text-[var(--accent)]"
                        : "text-[var(--text-secondary)] hover:bg-[var(--bg)]"
                    }`}
                  >
                    <span>{t.label}</span>
                    {count != null && (
                      <span
                        className={`text-[11px] font-mono-data tabular-nums ${
                          active
                            ? "text-[var(--accent)]"
                            : "text-[var(--text-muted)]"
                        }`}
                      >
                        {count.toLocaleString()}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
