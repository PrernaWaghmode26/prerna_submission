import type { RiskSeverity } from "@/lib/api-types";
import { cn } from "@/lib/utils";

const styles: Record<RiskSeverity, string> = {
  critical: "bg-critical/15 text-critical border-critical/40",
  high: "bg-high/15 text-high border-high/40",
  medium: "bg-medium/15 text-medium border-medium/40",
  low: "bg-low/15 text-low border-low/40",
};

export function RiskBadge({ severity, risk }: { severity: RiskSeverity; risk?: number }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase tracking-wide",
        styles[severity],
      )}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity}
      {risk !== undefined && <span className="ml-1 opacity-70">{Math.round(risk * 100)}%</span>}
    </span>
  );
}
