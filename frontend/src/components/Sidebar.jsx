import React from "react";
import { useNavigate, useLocation } from "react-router-dom";

const TABS = [
  { id: "alerts", label: "Alerts", route: "/alerts" },
  { id: "settings", label: "Settings", route: "/settings" },
];

export default function Sidebar({ open = false, onClose }) {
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
        <div className="space-y-1">
          {TABS.map((t) => {
            const active = location.pathname === t.route;

            return (
              <button
                key={t.id}
                onClick={() => {
                  navigate(t.route);
                  onClose?.();
                }}
                className={`w-full text-left px-3 py-2 rounded-md text-sm font-medium transition ${
                  active
                    ? "bg-[var(--accent)]/10 text-[var(--accent)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg)]"
                }`}
              >
                {t.label}
              </button>
            );
          })}
        </div>
      </div>
    </>
  );
}
