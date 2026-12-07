import { useCallback, useEffect, useMemo, useState } from "react";
import { Cpu, Eye, Lock, Radar, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { EmptyState, LoadingGrid } from "@/components/security/DataStates";
import { ErrorBanner } from "@/components/security/ErrorBanner";
import { EventDetailDrawer } from "@/components/security/EventDetailDrawer";
import { StatCard } from "@/components/security/StatCard";
import { SeverityBadge, VerdictBadge } from "@/components/security/VerdictBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ApiError, cipheronApi } from "@/services/api";
import { formatCategory, formatTimestamp } from "@/services/utils";

export function ThreatIntelPage() {
  const [rules, setRules] = useState([]);
  const [summary, setSummary] = useState(null);
  const [evidenceEvents, setEvidenceEvents] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadIntel = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ruleList, sum, logsPage] = await Promise.all([
        cipheronApi.getRules(),
        cipheronApi.getDashboardStats(),
        cipheronApi.getLogs({ page: 1, page_size: 20 }),
      ]);
      setRules(ruleList);
      setSummary(sum);

      // Fetch full forensic match evidence for the latest non-clean events from SQLite
      const flaggedItems = logsPage.items.filter((ev) => ev.verdict !== "ALLOW").slice(0, 6);
      const details = await Promise.all(
        flaggedItems.map((ev) => cipheronApi.getLogDetail(ev.id).catch(() => null))
      );
      setEvidenceEvents(details.filter(Boolean));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load threat intelligence.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIntel();
  }, [loadIntel]);

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (categoryFilter !== "ALL" && r.category !== categoryFilter) return false;
      if (
        q &&
        !r.rule_id.toLowerCase().includes(q) &&
        !r.rule_name.toLowerCase().includes(q) &&
        !r.description.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [rules, search, categoryFilter]);

  const criticalCount = rules.filter((r) => r.severity === "critical").length;
  const activeCount = rules.filter((r) => r.enabled).length;
  const uniqueCategories = new Set(rules.map((r) => r.category)).size;
  const totalRuleHits = summary
    ? summary.top_rules.reduce((acc, item) => acc + item.hits, 0)
    : 0;

  return (
    <div className="animate-fade-slide space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-50">Threat Intelligence</h1>
          <p className="text-xs text-slate-400">
            Live detection signatures, SQLite hit telemetry, and captured forensic evidence from real scans.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={loadIntel} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh Intel
        </Button>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadIntel} />}

      {loading ? (
        <LoadingGrid rows={4} />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              title="Loaded Signatures"
              value={rules.length}
              subtitle={`${activeCount} enabled in active policy`}
              icon={Radar}
              tone="cyan"
            />
            <StatCard
              title="Critical Rules"
              value={criticalCount}
              subtitle={`${uniqueCategories} threat categories covered`}
              icon={ShieldAlert}
              tone="red"
            />
            <StatCard
              title="Recorded Rule Hits"
              value={totalRuleHits}
              subtitle="Across persisted SQLite events"
              icon={Eye}
              tone="violet"
            />
            <StatCard
              title="Active Detections"
              value={evidenceEvents.length}
              subtitle="Recent flagged/blocked forensic traces"
              icon={Lock}
              tone="emerald"
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <Card className="glass-panel lg:col-span-7">
              <CardHeader>
                <CardTitle>Captured Detection Evidence (SQLite)</CardTitle>
                <CardDescription>
                  Actual matched threat rules, obfuscation signals, and scrubbed evidence from recent events
                </CardDescription>
              </CardHeader>
              <CardContent>
                {evidenceEvents.length === 0 ? (
                  <EmptyState
                    icon={ShieldAlert}
                    title="No Threat Evidence Captured Yet"
                    description="Run scans or Red Team simulations to inspect real matched detection evidence here."
                  />
                ) : (
                  <div className="space-y-3">
                    {evidenceEvents.map((ev) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => {
                          setSelectedEvent(ev);
                          setDrawerOpen(true);
                        }}
                        className="w-full cursor-pointer rounded-xl border border-slate-800/90 bg-slate-950/65 p-3.5 text-left transition-all hover:border-cyan-500/40"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <VerdictBadge verdict={ev.verdict} />
                            <SeverityBadge severity={ev.severity} />
                            <span className="font-mono text-[11px] text-slate-400">
                              {formatTimestamp(ev.created_at)}
                            </span>
                          </div>
                          <span className="font-mono text-xs font-semibold text-cyan-300">
                            Score {ev.risk_score.toFixed(1)}
                          </span>
                        </div>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {ev.matches.map((m, idx) => (
                            <Badge key={`${ev.id}-${m.rule_id}-${idx}`} variant="outline">
                              {m.rule_id}: {m.rule_name}
                            </Badge>
                          ))}
                          {ev.obfuscation_flags.map((f) => (
                            <Badge key={`${ev.id}-${f}`} variant="warning">
                              {formatCategory(f)}
                            </Badge>
                          ))}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className="glass-panel lg:col-span-5">
              <CardHeader>
                <CardTitle>Live Rule Hit Telemetry</CardTitle>
                <CardDescription>Top triggered signatures from GET /api/v1/dashboard/stats</CardDescription>
              </CardHeader>
              <CardContent>
                {!summary || summary.top_rules.length === 0 ? (
                  <EmptyState
                    icon={Cpu}
                    title="No Rule Telemetry Yet"
                    description="Run scans or benchmarks to measure signature hit frequencies."
                  />
                ) : (
                  <div className="h-[260px] w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={summary.top_rules}
                        layout="vertical"
                        margin={{ left: 10, right: 16 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1b2544" />
                        <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                        <YAxis type="category" dataKey="rule_id" stroke="#94a3b8" fontSize={11} width={66} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0a1022",
                            borderColor: "#24335e",
                            borderRadius: "10px",
                            fontSize: "12px",
                          }}
                        />
                        <Bar dataKey="hits" name="Detections" fill="#8b5cf6" radius={[0, 4, 4, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <Card className="glass-panel">
            <CardHeader>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle>Detection Signature Matrix ({filteredRules.length})</CardTitle>
                  <CardDescription>Live rule catalog from GET /api/v1/rules</CardDescription>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div className="relative">
                    <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                    <Input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Search rule ID or keyword..."
                      className="pl-9"
                    />
                  </div>
                  <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                    <SelectTrigger>
                      <SelectValue placeholder="Category" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL">All Categories</SelectItem>
                      <SelectItem value="prompt_injection">Prompt Injection</SelectItem>
                      <SelectItem value="jailbreak">Jailbreak</SelectItem>
                      <SelectItem value="pii_leakage">PII & Secrets</SelectItem>
                      <SelectItem value="malicious_intent">Malicious Intent</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {filteredRules.map((rule) => (
                <div
                  key={rule.rule_id}
                  className="rounded-xl border border-slate-800/90 bg-slate-950/65 p-4 transition-colors hover:border-cyan-500/35"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-cyan-300">
                        {rule.rule_id}
                      </span>
                      <span className="text-xs font-semibold text-slate-100">{rule.rule_name}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={rule.severity} />
                      <Badge variant={rule.enabled ? "success" : "secondary"}>
                        {rule.enabled ? "ON" : "OFF"}
                      </Badge>
                    </div>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-400">{rule.description}</p>
                  <div className="mt-2.5 flex items-center justify-between text-[11px] text-slate-500">
                    <span>Category: {formatCategory(rule.category)}</span>
                    <span className="font-mono">Weight: {rule.weight}</span>
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        </>
      )}

      <EventDetailDrawer event={selectedEvent} open={drawerOpen} onOpenChange={setDrawerOpen} />
    </div>
  );
}
