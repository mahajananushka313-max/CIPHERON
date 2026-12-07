import { Card, CardContent } from "@/components/ui/card";
import { cn } from "@/services/utils";

const TONE_MAP = {
  cyan: "text-cyan-300 bg-cyan-500/12 border-cyan-500/30 shadow-[0_0_20px_-6px_rgba(6,182,212,0.45)]",
  violet:
    "text-violet-300 bg-violet-500/12 border-violet-500/30 shadow-[0_0_20px_-6px_rgba(139,92,246,0.45)]",
  emerald:
    "text-emerald-300 bg-emerald-500/12 border-emerald-500/30 shadow-[0_0_20px_-6px_rgba(16,185,129,0.4)]",
  amber:
    "text-amber-300 bg-amber-500/12 border-amber-500/30 shadow-[0_0_20px_-6px_rgba(245,158,11,0.4)]",
  red: "text-red-300 bg-red-500/12 border-red-500/30 shadow-[0_0_20px_-6px_rgba(239,68,68,0.45)]",
  slate: "text-slate-300 bg-slate-800/80 border-slate-700",
};

export function StatCard({ title, value, subtitle, icon: Icon, tone = "cyan" }) {
  return (
    <Card className="glass-panel transition-all duration-200 hover:-translate-y-0.5 hover:border-cyan-500/35">
      <CardContent className="flex items-start justify-between p-5">
        <div className="space-y-1">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            {title}
          </p>
          <p className="text-2xl font-bold tracking-tight text-slate-50">{value}</p>
          {subtitle && <p className="text-[11px] text-slate-400">{subtitle}</p>}
        </div>
        <div className={cn("rounded-xl border p-2.5", TONE_MAP[tone])}>
          <Icon className="h-4 w-4" />
        </div>
      </CardContent>
    </Card>
  );
}
