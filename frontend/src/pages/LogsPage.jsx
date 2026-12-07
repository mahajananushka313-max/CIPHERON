import { useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, RefreshCw, ScrollText, Search, Trash2 } from "lucide-react";

import {
  DataSourceBanner,
  EmptyState,
  SuccessBanner,
} from "@/components/security/DataStates";
import { ErrorBanner } from "@/components/security/ErrorBanner";
import { EventDetailDrawer } from "@/components/security/EventDetailDrawer";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useBackendStatus } from "@/hooks/useHealth";
import { ApiError, cipheronApi } from "@/services/api";
import { formatCategory, formatTimestamp } from "@/services/utils";

export function LogsPage() {
  const { connected } = useBackendStatus();
  const [data, setData] = useState(null);
  const [page, setPage] = useState(1);
  const [verdict, setVerdict] = useState("ALL");
  const [severity, setSeverity] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [sortBy, setSortBy] = useState("created_at:desc");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [successMsg, setSuccessMsg] = useState(null);
  const [error, setError] = useState(null);

  const [selectedEvent, setSelectedEvent] = useState(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sort_by, sort_dir] = sortBy.split(":");
      const res = await cipheronApi.getLogs({
        page,
        page_size: 12,
        verdict,
        severity,
        category,
        q: search,
        sort_by,
        sort_dir,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to fetch security logs.");
    } finally {
      setLoading(false);
    }
  }, [page, verdict, severity, category, search, sortBy]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const openDetail = async (id) => {
    try {
      const detail = await cipheronApi.getLogDetail(id);
      setSelectedEvent(detail);
      setDrawerOpen(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Unable to load event details.");
    }
  };

  const handleDeleteRow = async (e, id) => {
    e.stopPropagation();
    setError(null);
    setSuccessMsg(null);
    try {
      await cipheronApi.deleteLog(id);
      setSuccessMsg(`Deleted event ${id} from SQLite.`);
      await loadLogs();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to delete log entry.");
    }
  };

  const handleClearLogs = async () => {
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await cipheronApi.clearLogs();
      setPage(1);
      setSuccessMsg(`Cleared ${res.deleted_count} log record(s) from SQLite.`);
      await loadLogs();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to clear logs.");
    }
  };

  return (
    <div className="animate-fade-slide space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-slate-50">Security Logs</h1>
            <DataSourceBanner connected={connected} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            SQLite-backed telemetry with sensitive passwords, API keys, and PII automatically scrubbed before storage.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={loadLogs} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
          </Button>
          <Button variant="destructive" size="sm" onClick={handleClearLogs}>
            <Trash2 className="h-3.5 w-3.5" /> Clear Logs
          </Button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadLogs} />}
      {successMsg && <SuccessBanner message={successMsg} />}

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle>Forensic Event Stream</CardTitle>
          <CardDescription>
            {data ? `${data.total} matching SQLite events` : "Loading events..."}
          </CardDescription>
          <div className="mt-3 grid grid-cols-1 gap-3 pt-2 sm:grid-cols-2 lg:grid-cols-5">
            <div className="relative">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <Input
                aria-label="Search security logs by prompt text or scan ID"
                placeholder="Search prompt text or scan ID..."
                value={search}
                onChange={(e) => {
                  setPage(1);
                  setSearch(e.target.value);
                }}
                className="pl-9"
              />
            </div>

            <Select
              value={verdict}
              onValueChange={(val) => {
                setPage(1);
                setVerdict(val);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="Filter Verdict" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Verdicts</SelectItem>
                <SelectItem value="BLOCK">BLOCK</SelectItem>
                <SelectItem value="REDACT">REDACT</SelectItem>
                <SelectItem value="FLAG">FLAG</SelectItem>
                <SelectItem value="ALLOW">ALLOW</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={severity}
              onValueChange={(val) => {
                setPage(1);
                setSeverity(val);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="Filter Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Severities</SelectItem>
                <SelectItem value="CRITICAL">CRITICAL</SelectItem>
                <SelectItem value="HIGH">HIGH</SelectItem>
                <SelectItem value="MEDIUM">MEDIUM</SelectItem>
                <SelectItem value="LOW">LOW</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={category}
              onValueChange={(val) => {
                setPage(1);
                setCategory(val);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="Filter Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Categories</SelectItem>
                <SelectItem value="prompt_injection">Prompt Injection</SelectItem>
                <SelectItem value="jailbreak">Jailbreak</SelectItem>
                <SelectItem value="pii_leakage">PII & Secrets</SelectItem>
                <SelectItem value="malicious_intent">Malicious Intent</SelectItem>
                <SelectItem value="obfuscation">Obfuscation</SelectItem>
              </SelectContent>
            </Select>

            <Select
              value={sortBy}
              onValueChange={(val) => {
                setPage(1);
                setSortBy(val);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="Sort By" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="created_at:desc">Newest First</SelectItem>
                <SelectItem value="created_at:asc">Oldest First</SelectItem>
                <SelectItem value="risk_score:desc">Highest Risk</SelectItem>
                <SelectItem value="risk_score:asc">Lowest Risk</SelectItem>
                <SelectItem value="latency_ms:desc">Slowest Latency</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>

        <CardContent>
          {loading ? (
            <div className="space-y-2 py-4">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="h-12 animate-pulse rounded-lg bg-slate-900/70" />
              ))}
            </div>
          ) : !data || data.items.length === 0 ? (
            <EmptyState
              icon={ScrollText}
              title="No Security Logs Found"
              description="No recorded SQLite events match your current filters."
            />
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Timestamp</TableHead>
                    <TableHead>Verdict</TableHead>
                    <TableHead>Score</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead>Scrubbed Prompt Preview</TableHead>
                    <TableHead>Policy</TableHead>
                    <TableHead className="text-right">Latency</TableHead>
                    <TableHead className="w-10" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.items.map((ev) => (
                    <TableRow
                      key={ev.id}
                      onClick={() => openDetail(ev.id)}
                      className="cursor-pointer"
                    >
                      <TableCell className="whitespace-nowrap font-mono text-[11px] text-slate-400">
                        {formatTimestamp(ev.created_at)}
                      </TableCell>
                      <TableCell>
                        <VerdictBadge verdict={ev.verdict} />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold">{ev.risk_score.toFixed(1)}</span>
                          <SeverityBadge severity={ev.severity} />
                        </div>
                      </TableCell>
                      <TableCell>
                        {ev.primary_category ? (
                          <Badge variant="outline">{formatCategory(ev.primary_category)}</Badge>
                        ) : (
                          <span className="text-slate-500">Clean</span>
                        )}
                      </TableCell>
                      <TableCell className="max-w-sm truncate font-mono text-[11px] text-slate-300">
                        {ev.prompt_preview}
                      </TableCell>
                      <TableCell className="text-slate-400">{ev.policy_name}</TableCell>
                      <TableCell className="text-right font-mono text-[11px] text-slate-400">
                        {ev.latency_ms} ms
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          aria-label={`Delete security event ${ev.id}`}
                          title="Delete log"
                          onClick={(e) => handleDeleteRow(e, ev.id)}
                          className="cursor-pointer rounded p-1 text-slate-500 hover:bg-red-500/15 hover:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
                <span>
                  Page {data.page} of {data.total_pages}
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    <ChevronLeft className="h-3.5 w-3.5" /> Prev
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page >= data.total_pages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next <ChevronRight className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <EventDetailDrawer event={selectedEvent} open={drawerOpen} onOpenChange={setDrawerOpen} />
    </div>
  );
}
