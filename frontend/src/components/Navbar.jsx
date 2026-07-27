import React from "react";
import { RefreshCw, Radar, Sun, Moon, LogOut, Menu } from "lucide-react";

export default function Navbar({ onRefresh, onToggleDark, dark, onLogout, onMenuClick }) {
  return (
    <div className="bg-[var(--card)] border-b border-[var(--border)] px-3 sm:px-6 py-3">
      <div className="flex justify-between items-center">
        <div className="flex items-center gap-3 min-w-0">
          <button
            onClick={onMenuClick}
            aria-label="Toggle navigation menu"
            className="md:hidden p-2 -ml-1 border border-[var(--border)] rounded-md text-[var(--text-secondary)] hover:bg-[var(--bg)] transition shrink-0"
          >
            <Menu className="w-4 h-4" />
          </button>

          <div className="w-9 h-9 rounded-md bg-[var(--accent)] flex items-center justify-center shrink-0">
            <Radar className="w-5 h-5 text-white" />
          </div>
          <div className="min-w-0">
            <h1 className="text-base font-semibold text-[var(--text)] leading-tight tracking-tight truncate">
              Suricata SOC
            </h1>
            <p className="text-[10px] uppercase tracking-[0.12em] font-mono-data text-[var(--text-muted)] leading-tight truncate hidden sm:block">
              Network Intrusion Detection
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 sm:gap-4 shrink-0">
          <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-full bg-[var(--status-good)]/10">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[var(--status-good)] opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[var(--status-good)]"></span>
            </span>
            <span className="text-xs font-medium text-[var(--status-good)]">
              Monitoring active
            </span>
          </div>

          <div className="h-6 w-px bg-[var(--border)] hidden lg:block" />

          <button
            onClick={onRefresh}
            className="flex items-center gap-2 px-2.5 sm:px-3 py-1.5 text-sm font-medium bg-[var(--accent)] text-white rounded-md hover:opacity-90 transition"
          >
            <RefreshCw className="w-4 h-4" />
            <span className="hidden sm:inline">Refresh</span>
          </button>
          <button
            onClick={onToggleDark}
            aria-label="Toggle dark mode"
            className="p-2 border border-[var(--border)] rounded-md text-[var(--text-secondary)] hover:bg-[var(--bg)] transition"
          >
            {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
          {onLogout && (
            <button
              onClick={onLogout}
              aria-label="Log out"
              title="Log out"
              className="p-2 border border-[var(--border)] rounded-md text-[var(--text-secondary)] hover:bg-[var(--bg)] transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
