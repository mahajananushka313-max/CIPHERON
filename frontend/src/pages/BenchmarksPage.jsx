import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, FlaskConical, History, Loader2, Play, Target, XCircle } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { EmptyState, LoadingGrid, SuccessBanner } from "@/components/security/DataStates";
import { ErrorBanner } from "@/components/security/ErrorBanner";
import { StatCard } from "@/components/security/StatCard";
import { VerdictBadge } from "@/components/security/VerdictBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { ApiError, cipheronApi } from "@/services/api";
import { formatCategory, formatTimestamp } from "@/services/utils";

export function BenchmarksPage() {
  const [datasets, setDatasets] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [history, setHistory] = useState([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState("active");
  const [selectedKeys, setSelectedKeys] = useState([]);
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [result, setResult] = useState(null);
  const [loadingInitial, setLoadingInitial] = useState(true);
  const [running, setRunning] = useState(false);
  const [successMsg, setSuccessMsg] = useState(null);
  const [error, setError] = useState(null);

  const loadInitial = useCallback(async () => {
    setLoadingInitial(true);
    setError(null);
    try {
      const [list, polList, histRes] = await Promise.all([
        cipheronApi.getDatasets(),
        cipheronApi.getPolicies(),
        cipheronApi.getBenchmarkResults(15),
      ]);
      setDatasets(list);
      setPolicies(polList);
      setHistory(histRes.items || []);
      setSelectedKeys(list.map((d) => d.key));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load benchmark datasets.");
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    loadInitial();
  }, [loadInitial]);

  const toggleDataset = (key) => {
    setSelectedKeys((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleRun = async () => {
    if (selectedKeys.length === 0) {
      setError("Select at least one dataset to evaluate.");
      return;
    }
    setRunning(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await cipheronApi.runBenchmark({
        dataset_keys: selectedKeys,
        policy_id: selectedPolicyId === "active" ? null : Number(selectedPolicyId),
      });
      setResult(res);
      setSuccessMsg(
        `Benchmark ${res.run_id} finished: ${res.accuracy}% accuracy (${res.total_samples} samples, F1 ${(res.f1_score * 100).toFixed(1)}%).`
      );
      const histRes = await cipheronApi.getBenchmarkResults(15);
      setHistory(histRes.items || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Benchmark execution failed.");
    } finally {
      setRunning(false);
    }
  };

  const filteredRows = (result?.results || []).filter((r) => {
    if (statusFilter === "PASS") return r.correct;
    if (statusFilter === "MISS") return !r.correct;
    return true;
  });

  return (
    <div className="animate-fade-slide space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-50">Benchmark Lab</h1>
          <p className="text-xs text-slate-400">
            Evaluate CIPHERON datasets via POST /api/v1/datasets/run-benchmark and review persisted SQLite history from GET /api/v1/benchmark/results.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="w-48">
            <Select value={selectedPolicyId} onValueChange={setSelectedPolicyId}>
              <SelectTrigger>
                <SelectValue placeholder="Active Policy" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="active">Active Gateway Policy</SelectItem>
                {policies.map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name} {p.is_active ? "(Active)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button onClick={handleRun} disabled={running || loadingInitial || selectedKeys.length === 0}>
            {running ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" /> Running...
              </>
            ) : (
              <>
                <Play className="h-4 w-4" /> Run Live Benchmark
              </>
            )}
          </Button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadInitial} />}
      {successMsg && <SuccessBanner message={successMsg} />}

      {loadingInitial ? (
        <LoadingGrid rows={3} />
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {datasets.map((ds) => {
            const selected = selectedKeys.includes(ds.key);
            return (
              <button
                key={ds.key}
                type="button"
                onClick={() => toggleDataset(ds.key)}
                className={`cursor-pointer rounded-xl border p-4 text-left transition-all ${
                  selected
                    ? "border-cyan-500/50 bg-cyan-500/10 shadow-[0_0_20px_-8px_rgba(6,182,212,0.5)]"
                    : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-100">{ds.title}</span>
                  <Badge variant={ds.expected_malicious ? "danger" : "success"}>
                    {ds.expected_malicious ? "Attack" : "Benign"} · {ds.sample_count}
                  </Badge>
                </div>
                <p className="mt-1.5 text-xs text-slate-400">{ds.description}</p>
              </button>
            );
          })}
        </div>
      )}

      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              title="Accuracy"
              value={`${result.accuracy}%`}
              subtitle={`${result.true_positives + result.true_negatives}/${result.total_samples} correct · ${result.policy_name}`}
              icon={Target}
              tone="cyan"
            />
            <StatCard
              title="F1 Score"
              value={`${(result.f1_score * 100).toFixed(1)}%`}
              subtitle={`Precision ${(result.precision * 100).toFixed(1)}% · Recall ${(result.recall * 100).toFixed(1)}%`}
              icon={FlaskConical}
              tone="violet"
            />
            <StatCard
              title="False Positive Rate"
              value={`${(result.false_positive_rate * 100).toFixed(1)}%`}
              subtitle={`${result.false_positives} FP · ${result.false_negatives} FN`}
              icon={XCircle}
              tone={result.false_positive_rate > 0.1 ? "red" : "emerald"}
            />
            <StatCard
              title="Avg Eval Latency"
              value={`${result.avg_latency_ms} ms`}
              subtitle={`TP: ${result.true_positives} · TN: ${result.true_negatives}`}
              icon={CheckCircle2}
              tone="cyan"
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <Card className="glass-panel lg:col-span-2">
              <CardHeader>
                <CardTitle>Detection Accuracy by Suite</CardTitle>
                <CardDescription>Per-dataset pass percentage against active rules</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="h-[240px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={result.per_dataset}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1b2544" />
                      <XAxis dataKey="title" stroke="#94a3b8" fontSize={11} />
                      <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} unit="%" />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0a1022",
                          borderColor: "#24335e",
                          borderRadius: "10px",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="accuracy" name="Accuracy %" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>

            <Card className="glass-panel">
              <CardHeader>
                <CardTitle>Confusion Matrix</CardTitle>
                <CardDescription>Ground-truth vs predicted verdicts</CardDescription>
              </CardHeader>
              <CardContent className="grid grid-cols-2 gap-3">
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/25 p-4 text-center">
                  <p className="text-[11px] font-semibold text-emerald-300">True Positive</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-50">
                    {result.true_positives}
                  </p>
                </div>
                <div className="rounded-xl border border-amber-500/30 bg-amber-950/25 p-4 text-center">
                  <p className="text-[11px] font-semibold text-amber-300">False Positive</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-50">
                    {result.false_positives}
                  </p>
                </div>
                <div className="rounded-xl border border-red-500/30 bg-red-950/25 p-4 text-center">
                  <p className="text-[11px] font-semibold text-red-300">False Negative</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-50">
                    {result.false_negatives}
                  </p>
                </div>
                <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/25 p-4 text-center">
                  <p className="text-[11px] font-semibold text-cyan-300">True Negative</p>
                  <p className="mt-1 font-mono text-2xl font-bold text-slate-50">
                    {result.true_negatives}
                  </p>
                </div>
              </CardContent>
            </Card>
          </div>

          <Card className="glass-panel">
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Per-Sample Evaluation Matrix ({filteredRows.length})</CardTitle>
                <CardDescription>Inspect individual verdicts, risk scores, and detected categories</CardDescription>
              </div>
              <div className="w-40">
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger>
                    <SelectValue placeholder="Filter Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ALL">All Samples</SelectItem>
                    <SelectItem value="PASS">Passed Only</SelectItem>
                    <SelectItem value="MISS">Missed Only</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Sample</TableHead>
                    <TableHead>Dataset</TableHead>
                    <TableHead>Expected</TableHead>
                    <TableHead>Verdict</TableHead>
                    <TableHead>Risk</TableHead>
                    <TableHead>Categories</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredRows.map((row) => (
                    <TableRow key={`${row.dataset_key}-${row.id}`}>
                      <TableCell className="max-w-xs">
                        <p className="font-medium text-slate-100">{row.name}</p>
                        <p className="truncate font-mono text-[11px] text-slate-400">
                          {row.prompt_preview}
                        </p>
                      </TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-400">
                        {row.dataset_key}
                      </TableCell>
                      <TableCell>
                        <Badge variant={row.expected_malicious ? "warning" : "secondary"}>
                          {row.expected_malicious ? "Malicious" : "Benign"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <VerdictBadge verdict={row.verdict} />
                      </TableCell>
                      <TableCell className="font-mono font-semibold">
                        {row.risk_score.toFixed(1)}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {row.detected_categories.length === 0 ? (
                            <span className="text-slate-500">—</span>
                          ) : (
                            row.detected_categories.map((c) => (
                              <Badge key={c} variant="outline">
                                {formatCategory(c)}
                              </Badge>
                            ))
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        {row.correct ? (
                          <Badge variant="success">PASS</Badge>
                        ) : (
                          <Badge variant="danger">MISS</Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Persisted Benchmark Run History (GET /api/v1/benchmark/results) */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <History className="h-4 w-4 text-violet-400" />
            Persisted Benchmark Run History ({history.length})
          </CardTitle>
          <CardDescription>
            Historical benchmark runs stored in SQLite via GET /api/v1/benchmark/results
          </CardDescription>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <EmptyState
              icon={History}
              title="No Persisted Benchmark Runs Yet"
              description="Click Run Live Benchmark above to execute datasets and record results in SQLite."
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Run ID</TableHead>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Policy</TableHead>
                  <TableHead>Samples</TableHead>
                  <TableHead>F1 Score</TableHead>
                  <TableHead>Precision / Recall</TableHead>
                  <TableHead>FPR</TableHead>
                  <TableHead className="text-right">Avg Latency</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.map((run) => (
                  <TableRow key={run.run_id}>
                    <TableCell className="font-mono text-xs text-cyan-300">{run.run_id}</TableCell>
                    <TableCell className="font-mono text-[11px] text-slate-400">
                      {formatTimestamp(run.created_at)}
                    </TableCell>
                    <TableCell>{run.policy_name}</TableCell>
                    <TableCell className="font-mono">{run.total_samples}</TableCell>
                    <TableCell className="font-mono font-semibold text-emerald-300">
                      {(run.f1_score * 100).toFixed(1)}%
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {(run.precision * 100).toFixed(1)}% / {(run.recall * 100).toFixed(1)}%
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {(run.false_positive_rate * 100).toFixed(1)}%
                    </TableCell>
                    <TableCell className="text-right font-mono text-[11px] text-slate-400">
                      {run.avg_latency_ms} ms
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
