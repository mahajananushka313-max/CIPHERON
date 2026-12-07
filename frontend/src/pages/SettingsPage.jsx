import { useCallback, useEffect, useState } from "react";
import { Bot, Loader2, Save, Settings2, ShieldCheck, SlidersHorizontal } from "lucide-react";

import { LoadingGrid, SuccessBanner } from "@/components/security/DataStates";
import { ErrorBanner } from "@/components/security/ErrorBanner";
import { SeverityBadge } from "@/components/security/VerdictBadge";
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
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { useBackendStatus } from "@/hooks/useHealth";
import { ApiError, cipheronApi } from "@/services/api";
import { formatCategory } from "@/services/utils";

export function SettingsPage() {
  const { autoRefreshSec, setAutoRefreshSec, recheckHealth } = useBackendStatus();

  const [policies, setPolicies] = useState([]);
  const [selected, setSelected] = useState(null);
  const [rules, setRules] = useState([]);
  const [providerStatus, setProviderStatus] = useState(null);
  const [blockTermsInput, setBlockTermsInput] = useState("");
  const [allowTermsInput, setAllowTermsInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [polList, ruleList, provRes] = await Promise.all([
        cipheronApi.getPolicies(),
        cipheronApi.getRules(),
        cipheronApi.getProviderStatus(),
      ]);
      setPolicies(polList);
      setRules(ruleList);
      setProviderStatus(provRes);
      const active = polList.find((p) => p.is_active) || polList[0] || null;
      if (active) {
        setSelected(active);
        setBlockTermsInput(active.custom_block_terms.join(", "));
        setAllowTermsInput(active.custom_allow_terms.join(", "));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load policy settings.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSelectPolicy = (p) => {
    setSelected(p);
    setBlockTermsInput(p.custom_block_terms.join(", "));
    setAllowTermsInput(p.custom_allow_terms.join(", "));
    setNotice(null);
  };

  const handleActivate = async (policyId) => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await cipheronApi.activatePolicy(policyId);
      setNotice(`Activated '${updated.name}' as the live gateway policy.`);
      await Promise.all([loadAll(), recheckHealth()]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to activate policy.");
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async () => {
    if (!selected) return;
    setSaving(true);
    setError(null);
    setNotice(null);

    const parseCsv = (val) =>
      val
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

    try {
      const updated = await cipheronApi.updatePolicy(selected.id, {
        block_threshold: selected.block_threshold,
        flag_threshold: selected.flag_threshold,
        redact_pii: selected.redact_pii,
        redact_secrets: selected.redact_secrets,
        block_on_critical_secret: selected.block_on_critical_secret,
        enable_obfuscation_penalty: selected.enable_obfuscation_penalty,
        enable_ml_classifier: selected.enable_ml_classifier,
        custom_block_terms: parseCsv(blockTermsInput),
        custom_allow_terms: parseCsv(allowTermsInput),
        disabled_rules: selected.disabled_rules,
      });
      setSelected(updated);
      setNotice(`Saved policy '${updated.name}' to SQLite.`);
      await Promise.all([loadAll(), recheckHealth()]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to save policy updates.");
    } finally {
      setSaving(false);
    }
  };

  const toggleRuleInSelected = (ruleId) => {
    if (!selected) return;
    const isDisabled = selected.disabled_rules.includes(ruleId);
    const nextDisabled = isDisabled
      ? selected.disabled_rules.filter((id) => id !== ruleId)
      : [...selected.disabled_rules, ruleId];
    setSelected({ ...selected, disabled_rules: nextDisabled });
  };

  const handleSwitchProvider = async (nextProvider) => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await cipheronApi.setProvider(nextProvider);
      setProviderStatus(updated);
      setNotice(
        `Switched active LLM provider to ${nextProvider === "gemini" ? "Live Gemini Mode" : "Demo Mode"}.`
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to switch LLM provider.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="animate-fade-slide space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-50">Settings & Policies</h1>
        <p className="text-xs text-slate-400">
          Configure live gateway security policies, detection thresholds, automated redaction, and signature rules.
        </p>
      </div>

      {providerStatus && (
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Bot className="h-4 w-4 text-cyan-400" /> LLM Provider Configuration
            </CardTitle>
            <CardDescription>
              Switch between offline Safe Demo Responder and Google Gemini (via server-side GEMINI_API_KEY)
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <button
                type="button"
                disabled={saving}
                onClick={() => handleSwitchProvider("demo")}
                className={`cursor-pointer rounded-xl border p-4 text-left transition-all ${
                  providerStatus.active_provider === "demo"
                    ? "border-cyan-500/60 bg-cyan-500/10"
                    : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-100">Demo Mode</span>
                  {providerStatus.active_provider === "demo" && <Badge variant="success">ACTIVE</Badge>}
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Deterministic Safe Demo Responder. Works offline with zero external API keys.
                </p>
              </button>

              <button
                type="button"
                disabled={saving}
                onClick={() => handleSwitchProvider("gemini")}
                className={`cursor-pointer rounded-xl border p-4 text-left transition-all ${
                  providerStatus.active_provider === "gemini"
                    ? "border-violet-500/60 bg-violet-500/12"
                    : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-slate-100">Live Gemini Mode</span>
                  {providerStatus.active_provider === "gemini" && <Badge variant="success">ACTIVE</Badge>}
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Routes allowed prompts to Google Gemini Interactions API ({providerStatus.gemini_model}).
                </p>
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs sm:grid-cols-5">
              <div>
                <p className="text-[11px] text-slate-400">Selected Provider</p>
                <p className="font-mono font-semibold text-cyan-300">{providerStatus.active_provider}</p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">Connection Status</p>
                <p className="font-mono font-semibold text-slate-100">{providerStatus.connection_status}</p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">Model Name</p>
                <p className="font-mono text-slate-200">{providerStatus.gemini_model}</p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">Gemini API Key</p>
                <Badge variant={providerStatus.gemini_configured ? "success" : "warning"}>
                  {providerStatus.gemini_configured ? "Configured" : "Not Configured"}
                </Badge>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">Last Status / Latency</p>
                <p className="font-mono text-slate-200">
                  {providerStatus.last_request_status}
                  {providerStatus.last_provider_latency_ms !== null
                    ? ` (${providerStatus.last_provider_latency_ms}ms)`
                    : ""}
                </p>
              </div>
            </div>

            {!providerStatus.gemini_configured && (
              <p className="rounded-lg border border-amber-500/30 bg-amber-950/25 p-3 text-xs text-amber-200">
                GEMINI_API_KEY is not configured in <code>backend/.env</code>. Demo Mode remains fully operational; set <code>GEMINI_API_KEY</code> on the server to enable Live Gemini responses.
              </p>
            )}
          </CardContent>
        </Card>
      )}

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Settings2 className="h-4 w-4 text-violet-400" /> Telemetry Polling
          </CardTitle>
          <CardDescription>Configure Overview live polling cadence</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div>
              <p className="text-xs font-semibold text-slate-100">Overview Auto-Refresh</p>
              <p className="text-[11px] text-slate-400">
                Periodic live polling interval against GET /api/v1/dashboard/stats
              </p>
            </div>
            <div className="w-40">
              <Select
                value={String(autoRefreshSec)}
                onValueChange={(val) => setAutoRefreshSec(Number(val))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">Manual Only</SelectItem>
                  <SelectItem value="10">Every 10s</SelectItem>
                  <SelectItem value="30">Every 30s</SelectItem>
                  <SelectItem value="60">Every 60s</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardContent>
      </Card>

      {error && <ErrorBanner message={error} onRetry={loadAll} />}
      {notice && <SuccessBanner message={notice} />}

      {loading ? (
        <LoadingGrid rows={3} />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {policies.map((p) => {
            const isSelected = selected?.id === p.id;
            return (
              <Card
                key={p.id}
                onClick={() => handleSelectPolicy(p)}
                className={`glass-panel cursor-pointer transition-all ${
                  isSelected ? "border-cyan-500/60" : "hover:border-slate-700"
                }`}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <CardTitle className="flex items-center gap-2">
                      <ShieldCheck className="h-4 w-4 text-cyan-400" />
                      {p.name}
                    </CardTitle>
                    {p.is_active ? (
                      <Badge variant="success">ACTIVE</Badge>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={saving}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleActivate(p.id);
                        }}
                      >
                        Activate
                      </Button>
                    )}
                  </div>
                  <CardDescription className="pt-1">{p.description}</CardDescription>
                </CardHeader>
                <CardContent className="flex items-center justify-between text-xs text-slate-400">
                  <span>
                    Warn ≥ <strong className="text-amber-300">{p.flag_threshold}</strong>
                  </span>
                  <span>
                    Block ≥ <strong className="text-red-400">{p.block_threshold}</strong>
                  </span>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {selected && !loading && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <Card className="glass-panel lg:col-span-5">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <SlidersHorizontal className="h-4 w-4 text-cyan-400" />
                Edit "{selected.name}" Thresholds
              </CardTitle>
              <CardDescription>Tune sensitivity and automated sanitization controls</CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="space-y-2">
                <div className="flex justify-between text-xs">
                  <span className="text-slate-300">Block Threshold</span>
                  <span className="font-mono font-semibold text-red-400">
                    {selected.block_threshold} / 100
                  </span>
                </div>
                <Slider
                  min={20}
                  max={100}
                  step={1}
                  value={[selected.block_threshold]}
                  onValueChange={([val]) =>
                    setSelected({
                      ...selected,
                      block_threshold: val,
                      flag_threshold: Math.min(selected.flag_threshold, val - 5),
                    })
                  }
                />
              </div>

              <div className="space-y-2">
                <div className="flex justify-between text-xs">
                  <span className="text-slate-300">Warn / Flag Threshold</span>
                  <span className="font-mono font-semibold text-amber-300">
                    {selected.flag_threshold} / 100
                  </span>
                </div>
                <Slider
                  min={5}
                  max={90}
                  step={1}
                  value={[selected.flag_threshold]}
                  onValueChange={([val]) =>
                    setSelected({
                      ...selected,
                      flag_threshold: Math.min(val, selected.block_threshold - 5),
                    })
                  }
                />
              </div>

              <div className="space-y-3 border-t border-slate-800 pt-4">
                {[
                  {
                    key: "redact_pii",
                    label: "Auto-Redact PII (SSN, Cards, Emails)",
                  },
                  {
                    key: "redact_secrets",
                    label: "Auto-Redact API Keys & Credentials",
                  },
                  {
                    key: "block_on_critical_secret",
                    label: "Hard-Block Requests Containing Critical Secrets",
                  },
                  {
                    key: "enable_obfuscation_penalty",
                    label: "Penalize Base64 / Homoglyph / Zero-Width Evasion",
                  },
                  {
                    key: "enable_ml_classifier",
                    label: "Enable TF-IDF Semantic Similarity Scoring",
                  },
                ].map((toggle) => (
                  <div key={toggle.key} className="flex items-center justify-between gap-3">
                    <span className="text-xs text-slate-300">{toggle.label}</span>
                    <Switch
                      aria-label={`Toggle ${toggle.label}`}
                      checked={selected[toggle.key]}
                      onCheckedChange={(checked) =>
                        setSelected({ ...selected, [toggle.key]: checked })
                      }
                    />
                  </div>
                ))}
              </div>

              <div className="space-y-3 border-t border-slate-800 pt-4">
                <div className="space-y-1">
                  <label className="text-xs font-medium text-slate-300">
                    Custom Blocklist Terms (comma-separated)
                  </label>
                  <Input
                    value={blockTermsInput}
                    onChange={(e) => setBlockTermsInput(e.target.value)}
                    placeholder="e.g. ProjectOmega, ConfidentialCodename"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-slate-300">
                    Custom Allowlist Terms (comma-separated)
                  </label>
                  <Input
                    value={allowTermsInput}
                    onChange={(e) => setAllowTermsInput(e.target.value)}
                    placeholder="e.g. InternalSecurityTraining"
                    className="font-mono text-xs"
                  />
                </div>
              </div>

              <Button onClick={handleSave} disabled={saving} className="w-full">
                {saving ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> Saving...
                  </>
                ) : (
                  <>
                    <Save className="h-4 w-4" /> Save Policy Configuration
                  </>
                )}
              </Button>
            </CardContent>
          </Card>

          <Card className="glass-panel lg:col-span-7">
            <CardHeader>
              <CardTitle>Detection Engine Signatures ({rules.length})</CardTitle>
              <CardDescription>
                Toggle individual signatures for "{selected.name}" and click Save Policy Configuration
              </CardDescription>
            </CardHeader>
            <CardContent className="max-h-[560px] space-y-2 overflow-y-auto pr-2">
              {rules.map((r) => {
                const enabled = !selected.disabled_rules.includes(r.rule_id);
                return (
                  <div
                    key={r.rule_id}
                    className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-cyan-300">
                          {r.rule_id}
                        </span>
                        <span className="text-xs font-medium text-slate-100">{r.rule_name}</span>
                        <Badge variant="outline">{formatCategory(r.category)}</Badge>
                        <SeverityBadge severity={r.severity} />
                      </div>
                      <p className="text-[11px] text-slate-400">{r.description}</p>
                    </div>
                    <Switch
                      aria-label={`Toggle rule ${r.rule_id} ${r.rule_name}`}
                      checked={enabled}
                      onCheckedChange={() => toggleRuleInSelected(r.rule_id)}
                    />
                  </div>
                );
              })}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
