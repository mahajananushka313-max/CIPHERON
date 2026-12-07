import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Database,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  DataSourceBanner,
  EmptyState,
  LoadingGrid,
} from "@/components/security/DataStates";
import { ErrorBanner } from "@/components/security/ErrorBanner";
import { EventDetailDrawer } from "@/components/security/EventDetailDrawer";
import { StatCard } from "@/components/security/StatCard";
import { VerdictBadge } from "@/components/security/VerdictBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useBackendStatus } from "@/hooks/useHealth";
import { ApiError, cipheronApi } from "@/services/api";
import { formatCategory, formatTimestamp } from "@/services/utils";

const CATEGORY_COLORS = ["#06b6d4", "#8b5cf6", "#ef4444", "#f59e0b", "#3b82f6", "#10b981"];

export function DashboardPage() {
  const { health, connected, autoRefreshSec } = useBackendStatus();

  const [summary, setSummary] = useState(null);
  const [recentEvents, setRecentEvents] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, logsRes] = await Promise.all([
        cipheronApi.getDashboardStats(),
        cipheronApi.getLogs({ page: 1, page_size: 6 }),
      ]);
      setSummary(sumRes);
      setRecentEvents(logsRes.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load dashboard telemetry.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    if (!autoRefreshSec) return;
    const id = window.setInterval(loadData, autoRefreshSec * 1000);
    return () => window.clearInterval(id);
  }, [autoRefreshSec, loadData]);

  const handleInspect = async (id) => {
    try {
      const detail = await cipheronApi.getLogDetail(id);
      setSelectedEvent(detail);
      setDrawerOpen(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Unable to load event details.");
    }
  };

  const threatsDetected = summary
    ? summary.blocked_count + summary.redacted_count + summary.flagged_count
    : 0;
  const detectionRate =
    summary && summary.total_events > 0
      ? ((threatsDetected / summary.total_events) * 100).toFixed(1)
      : "0.0";

  const protectionLayers = [
    {
      name: "Input Normalization & De-obfuscation",
      detail: "Unicode NFKC, Zero-Width, Homoglyph, Base64/Hex/URL",
      active: connected,
      icon: Cpu,
    },
    {
      name: "Multi-Vector Signature & PII Guards",
      detail: health ? `${health.rules_loaded} rules loaded` : "Awaiting backend health",
      active: connected,
      icon: Lock,
    },
    {
      name: "TF-IDF Semantic Threat Classifier",
      detail: "In-memory n-gram cosine similarity scoring",
      active: connected,
      icon: Target,
    },
    {
      name: "SQLite Telemetry & Output Guard",
      detail: health ? `DB: ${health.database} · Policy: ${health.active_policy}` : "Disconnected",
      active: connected && health?.database === "connected",
      icon: Database,
    },
  ];

  return (
    <div className="animate-fade-slide space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-slate-50">
              Security Operations Overview
            </h1>
            <DataSourceBanner connected={connected} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Live metrics computed directly from SQLite scan records via GET /api/v1/dashboard/stats.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={loadData} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button size="sm" asChild>
            <Link to="/scanner">
              Scan Prompt <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </Button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadData} />}

      {loading && !summary ? (
        <LoadingGrid rows={4} />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Total Prompts Scanned"
            value={summary ? summary.total_events.toLocaleString() : "0"}
            subtitle={
              summary
                ? `${summary.allowed_count} passed clean · ${summary.avg_latency_ms} ms avg`
                : "No records"
            }
            icon={Activity}
            tone="cyan"
          />
          <StatCard
            title="Threats Detected"
            value={threatsDetected.toLocaleString()}
            subtitle={
              summary
                ? `${summary.redacted_count} redacted · ${summary.flagged_count} flagged`
                : "No records"
            }
            icon={ShieldAlert}
            tone="violet"
          />
          <StatCard
            title="Threats Blocked"
            value={summary ? summary.blocked_count.toLocaleString() : "0"}
            subtitle={summary ? `${summary.block_rate}% hard-block rate` : "No records"}
            icon={Lock}
            tone="red"
          />
          <StatCard
            title="Detection Rate"
            value={`${detectionRate}%`}
            subtitle={summary ? `Mean risk score: ${summary.avg_risk_score}/100` : "No records"}
            icon={Target}
            tone="emerald"
          />
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card className="glass-panel lg:col-span-2">
          <CardHeader>
            <CardTitle>Threat Activity Timeline</CardTitle>
            <CardDescription>
              Real-time hourly breakdown of blocked attacks, flagged/redacted payloads, and allowed traffic
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!summary || summary.time_series.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="No Traffic Recorded Yet"
                description="Scan a prompt in Live Prompt Scanner, launch a Red Team barrage, or run a Benchmark to generate live database telemetry."
                action={
                  <Button size="sm" asChild>
                    <Link to="/scanner">Open Live Prompt Scanner</Link>
                  </Button>
                }
              />
            ) : (
              <div className="h-[275px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={summary.time_series}>
                    <defs>
                      <linearGradient id="gradCyan" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="gradViolet" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="gradCrimson" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.45} />
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2544" />
                    <XAxis dataKey="bucket" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0a1022",
                        borderColor: "#24335e",
                        borderRadius: "10px",
                        fontSize: "12px",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="allowed"
                      name="Allowed"
                      stroke="#06b6d4"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#gradCyan)"
                    />
                    <Area
                      type="monotone"
                      dataKey="flagged_or_redacted"
                      name="Flagged / Redacted"
                      stroke="#8b5cf6"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#gradViolet)"
                    />
                    <Area
                      type="monotone"
                      dataKey="blocked"
                      name="Blocked"
                      stroke="#ef4444"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#gradCrimson)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle>Attack Category Distribution</CardTitle>
            <CardDescription>Share of detections recorded in SQLite</CardDescription>
          </CardHeader>
          <CardContent>
            {!summary || summary.category_breakdown.length === 0 ? (
              <EmptyState
                icon={ShieldCheck}
                title="No Threats Classified"
                description="Detected attack categories will chart here as prompts are scanned."
              />
            ) : (
              <div className="space-y-4">
                <div className="h-[185px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={summary.category_breakdown}
                        dataKey="count"
                        nameKey="category"
                        innerRadius={48}
                        outerRadius={76}
                        paddingAngle={3}
                      >
                        {summary.category_breakdown.map((entry, idx) => (
                          <Cell
                            key={entry.category}
                            fill={CATEGORY_COLORS[idx % CATEGORY_COLORS.length]}
                          />
                        ))}
                      </Pie>
                      <Tooltip
                        formatter={(val, name) => [val, formatCategory(name)]}
                        contentStyle={{
                          backgroundColor: "#0a1022",
                          borderColor: "#24335e",
                          borderRadius: "10px",
                          fontSize: "12px",
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="space-y-2">
                  {summary.category_breakdown.slice(0, 5).map((cat, idx) => (
                    <div key={cat.category} className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <span
                          className="h-2.5 w-2.5 rounded-full"
                          style={{
                            backgroundColor: CATEGORY_COLORS[idx % CATEGORY_COLORS.length],
                          }}
                        />
                        <span className="text-slate-200">{formatCategory(cat.category)}</span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        {cat.count} hits · {cat.avg_score} avg
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-cyan-400" />
              System Protection Status
            </CardTitle>
            <CardDescription>Live backend security modules</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {protectionLayers.map((layer) => {
              const Icon = layer.icon;
              return (
                <div
                  key={layer.name}
                  className="flex items-start justify-between gap-3 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3"
                >
                  <div className="flex items-start gap-2.5">
                    <div className="mt-0.5 rounded-lg border border-cyan-500/25 bg-cyan-500/10 p-1.5 text-cyan-300">
                      <Icon className="h-3.5 w-3.5" />
                    </div>
                    <div>
                      <p className="text-xs font-semibold text-slate-100">{layer.name}</p>
                      <p className="text-[11px] text-slate-400">{layer.detail}</p>
                    </div>
                  </div>
                  <Badge variant={layer.active ? "success" : "danger"} className="shrink-0">
                    <CheckCircle2 className="h-3 w-3" />
                    {layer.active ? "ACTIVE" : "OFFLINE"}
                  </Badge>
                </div>
              );
            })}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Security Events</CardTitle>
              <CardDescription>
                Persisted in SQLite — click any row for full forensic evidence
              </CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link to="/logs">View All Logs</Link>
            </Button>
          </CardHeader>
          <CardContent>
            {recentEvents.length === 0 ? (
              <EmptyState
                icon={ShieldCheck}
                title="No Security Events Yet"
                description="Submit a prompt in Live Prompt Scanner to persist your first inspection record."
              />
            ) : (
              <div className="space-y-2">
                {recentEvents.map((ev) => (
                  <button
                    key={ev.id}
                    onClick={() => handleInspect(ev.id)}
                    className="flex w-full cursor-pointer flex-col gap-2 rounded-xl border border-slate-800/80 bg-slate-950/60 p-3 text-left transition-all hover:border-cyan-500/40 hover:bg-slate-900/90 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <VerdictBadge verdict={ev.verdict} />
                        {ev.primary_category && (
                          <Badge variant="outline">{formatCategory(ev.primary_category)}</Badge>
                        )}
                        <span className="font-mono text-[11px] text-slate-500">
                          {formatTimestamp(ev.created_at)}
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs text-slate-300">
                        {ev.prompt_preview}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-3 text-xs">
                      <span className="font-mono font-semibold text-slate-200">
                        {ev.risk_score.toFixed(1)}
                      </span>
                      <span className="text-[11px] text-slate-500">{ev.latency_ms} ms</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <EventDetailDrawer event={selectedEvent} open={drawerOpen} onOpenChange={setDrawerOpen} />
    </div>
  );
}
