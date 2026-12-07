import { useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Activity,
  FlaskConical,
  LayoutDashboard,
  Menu,
  Radar,
  RefreshCw,
  ScanSearch,
  ScrollText,
  Settings,
  Swords,
  TerminalSquare,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";

import logoUrl from "@/assets/cipheron-logo.svg";
import { useBackendStatus } from "@/hooks/useHealth";
import { cn } from "@/services/utils";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/live-demo", label: "Live Security Demonstration", icon: Activity },
  { to: "/scanner", label: "Live Prompt Scanner", icon: ScanSearch },
  { to: "/threat-intel", label: "Threat Intelligence", icon: Radar },
  { to: "/red-team", label: "Red Team Arena", icon: Swords },
  { to: "/benchmarks", label: "Benchmark Lab", icon: FlaskConical },
  { to: "/logs", label: "Security Logs", icon: ScrollText },
  { to: "/api-playground", label: "API Playground", icon: TerminalSquare },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  const { health, connected, checking, latencyMs, recheckHealth } = useBackendStatus();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const SidebarContent = (
    <div className="flex h-full flex-col justify-between overflow-y-auto">
      <div>
        <div className="flex items-center gap-3 border-b border-slate-800/80 px-5 py-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-violet-500/20 p-1.5 shadow-[0_0_24px_-4px_rgba(6,182,212,0.5)]">
            <img src={logoUrl} alt="CIPHERON" className="h-full w-full" />
          </div>
          <div>
            <span className="bg-gradient-to-r from-cyan-300 to-violet-300 bg-clip-text text-base font-bold tracking-wider text-transparent">
              CIPHERON
            </span>
            <p className="text-[11px] font-medium text-slate-400">AI Security Gateway</p>
          </div>
        </div>

        <nav className="mt-4 space-y-1 px-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-lg border px-3 py-2.5 text-[13px] font-medium transition-all",
                    isActive
                      ? "border-cyan-500/35 bg-gradient-to-r from-cyan-500/15 to-violet-500/10 text-cyan-200 shadow-[inset_0_0_12px_rgba(6,182,212,0.08)]"
                      : "border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Live Backend Connection Indicator */}
      <div className="m-3 rounded-xl border border-slate-800/90 bg-slate-950/85 p-3.5 text-xs">
        <div className="flex items-center justify-between">
          <span className="font-medium text-slate-400">FastAPI Backend</span>
          <button
            type="button"
            onClick={recheckHealth}
            title="Recheck backend health"
            className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px]"
          >
            <span
              className={cn(
                "h-2 w-2 rounded-full",
                checking
                  ? "bg-amber-400 animate-pulse"
                  : connected
                    ? "bg-emerald-400 animate-pulse"
                    : "bg-red-500"
              )}
            />
            <span
              className={
                checking ? "text-amber-300" : connected ? "text-emerald-400" : "text-red-400"
              }
            >
              {checking ? "CHECKING" : connected ? "CONNECTED" : "OFFLINE"}
            </span>
          </button>
        </div>

        {connected && health ? (
          <div className="mt-2.5 space-y-1 border-t border-slate-800/80 pt-2.5 text-[11px] text-slate-400">
            <div className="flex justify-between">
              <span>Active Policy</span>
              <span className="font-semibold text-cyan-300">{health.active_policy}</span>
            </div>
            <div className="flex justify-between">
              <span>Rules Loaded</span>
              <span className="font-mono text-slate-200">{health.rules_loaded}</span>
            </div>
            <div className="flex justify-between">
              <span>SQLite DB</span>
              <span className="font-mono text-emerald-300">{health.database}</span>
            </div>
            {latencyMs !== null && (
              <div className="flex justify-between">
                <span>Ping Latency</span>
                <span className="font-mono text-slate-300">{latencyMs} ms</span>
              </div>
            )}
          </div>
        ) : (
          !checking && (
            <div className="mt-2.5 border-t border-slate-800/80 pt-2.5 text-[11px] text-red-300">
              Cannot reach `/api/v1/health`. Click status to retry.
            </div>
          )
        )}
      </div>
    </div>
  );

  return (
    <div className="cyber-mesh-bg flex min-h-screen text-slate-100">
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/90 bg-[#060b1a]/85 backdrop-blur-md lg:block">
        <div className="sticky top-0 h-screen">{SidebarContent}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 border-r border-slate-800 bg-[#060b1a]">
            <button
              aria-label="Close navigation"
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-4 rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-4 w-4" />
            </button>
            {SidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-slate-800/90 bg-[#040712]/80 px-4 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              aria-label="Open navigation"
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden sm:inline">
                LLM Prompt Inspection, Red-Team Testing & Telemetry Console
              </span>
              <span className="font-semibold text-slate-200 sm:hidden">CIPHERON</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 text-xs">
            <button
              type="button"
              aria-label="Recheck backend connection status"
              onClick={recheckHealth}
              className={cn(
                "inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                connected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                  : "border-red-500/40 bg-red-500/15 text-red-300 hover:bg-red-500/25"
              )}
            >
              {connected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
              <span>
                {connected
                  ? `Backend Connected${latencyMs !== null ? ` (${latencyMs}ms)` : ""}`
                  : "Backend Disconnected"}
              </span>
              <RefreshCw className={cn("h-3 w-3 opacity-70", checking && "animate-spin")} />
            </button>

            {health && connected && (
              <span className="hidden rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-medium text-cyan-300 sm:inline-flex">
                Policy: {health.active_policy}
              </span>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
