import { CheckCircle2, Database } from "lucide-react";
import { Badge } from "@/components/ui/badge";

export function DataSourceBanner({ connected }) {
  return (
    <Badge variant={connected ? "success" : "danger"} className="gap-1.5 px-2.5 py-1 text-[11px]">
      <Database className="h-3 w-3" />
      {connected ? "LIVE SQLITE BACKEND" : "BACKEND DISCONNECTED"}
    </Badge>
  );
}

export function SuccessBanner({ message }) {
  if (!message) return null;
  return (
    <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-950/30 px-4 py-2.5 text-xs text-emerald-200">
      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
      <span>{message}</span>
    </div>
  );
}

export function LoadingGrid({ rows = 4 }) {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          className="h-28 animate-pulse rounded-xl border border-slate-800/80 bg-slate-900/50"
        />
      ))}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/40 px-6 py-12 text-center">
      {Icon && <Icon className="mb-3 h-9 w-9 text-slate-600" />}
      <p className="text-sm font-semibold text-slate-200">{title}</p>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
