import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { HighlightedPayload } from "@/components/security/HighlightedPayload";
import { RiskGauge } from "@/components/security/RiskGauge";
import { SeverityBadge, VerdictBadge } from "@/components/security/VerdictBadge";
import { formatCategory, formatTimestamp } from "@/services/utils";

export function EventDetailDrawer({ event, open, onOpenChange }) {
  if (!event) return null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2">
            <VerdictBadge verdict={event.verdict} />
            <SeverityBadge severity={event.severity} />
            <span className="font-mono text-xs text-slate-400">ID: {event.id}</span>
          </div>
          <DialogTitle className="pt-2">Security Event Forensic Report</DialogTitle>
          <DialogDescription>
            {formatTimestamp(event.created_at)} · Mode: {event.mode.toUpperCase()} · Policy:{" "}
            {event.policy_name} · Latency: {event.latency_ms} ms
          </DialogDescription>
        </DialogHeader>

        <div className="mt-4 space-y-5">
          <RiskGauge score={event.risk_score} />

          {event.obfuscation_flags.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-xs font-semibold text-slate-300">Obfuscation Signals</p>
              <div className="flex flex-wrap gap-1.5">
                {event.obfuscation_flags.map((flag) => (
                  <Badge key={flag} variant="warning">
                    {formatCategory(flag)}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <div className="space-y-1.5">
            <p className="text-xs font-semibold text-slate-300">
              Raw Inbound Prompt (Threat Spans Highlighted)
            </p>
            <HighlightedPayload text={event.raw_prompt} matches={event.matches} />
          </div>

          {event.sanitized_prompt !== event.raw_prompt && (
            <div className="space-y-1.5">
              <p className="text-xs font-semibold text-cyan-300">Sanitized / Redacted Prompt</p>
              <pre className="whitespace-pre-wrap break-words rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3 font-mono text-xs text-cyan-100">
                {event.sanitized_prompt}
              </pre>
            </div>
          )}

          {event.sanitized_response && (
            <div className="space-y-1.5">
              <p className="text-xs font-semibold text-slate-300">Outbound Response (Post-Guard)</p>
              <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950/90 p-3 font-mono text-xs text-slate-300">
                {event.sanitized_response}
              </pre>
            </div>
          )}

          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-300">
              Triggered Detection Rules ({event.matches.length})
            </p>
            {event.matches.length === 0 ? (
              <p className="text-xs text-slate-400">No threat rules triggered.</p>
            ) : (
              <div className="space-y-2">
                {event.matches.map((m, idx) => (
                  <div
                    key={`${m.rule_id}-${idx}`}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-cyan-300">{m.rule_id}</span>
                        <span className="font-medium text-slate-100">{m.rule_name}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant="outline">{formatCategory(m.category)}</Badge>
                        <SeverityBadge severity={m.severity} />
                      </div>
                    </div>
                    <p className="mt-1.5 text-slate-400">{m.description}</p>
                    <p className="mt-1 font-mono text-[11px] text-slate-300">
                      Source: <span className="text-cyan-400">{m.source}</span> · Confidence:{" "}
                      {(m.confidence * 100).toFixed(0)}% · Match:{" "}
                      <span className="text-red-300">"{m.matched_text}"</span>
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
