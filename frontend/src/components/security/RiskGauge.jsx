import { cn } from "@/services/utils";

export function RiskGauge({ score }) {
  const clamped = Math.max(0, Math.min(100, score));
  const barColor =
    clamped >= 70
      ? "bg-red-500 shadow-[0_0_12px_rgba(239,68,68,0.6)]"
      : clamped >= 40
        ? "bg-amber-400 shadow-[0_0_12px_rgba(245,158,11,0.5)]"
        : "bg-emerald-400 shadow-[0_0_12px_rgba(16,185,129,0.4)]";

  const textColor =
    clamped >= 70 ? "text-red-400" : clamped >= 40 ? "text-amber-300" : "text-emerald-400";

  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between">
        <span className="text-xs font-medium text-slate-400">Composite Risk Score</span>
        <span className={cn("font-mono text-lg font-bold", textColor)}>
          {clamped.toFixed(1)}
          <span className="text-xs font-normal text-slate-500"> / 100</span>
        </span>
      </div>
      <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
        <div
          className={cn("h-full rounded-full transition-all duration-500", barColor)}
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}
