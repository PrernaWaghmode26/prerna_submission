import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ChevronDown, X } from "lucide-react";
import { zodValidator, fallback } from "@tanstack/zod-adapter";
import { z } from "zod";
import { AppShell } from "@/components/AppShell";
import { RiskBadge } from "@/components/RiskBadge";
import { api } from "@/lib/api-client";
import type { Alert, AttackType, RiskSeverity } from "@/lib/api-types";

const searchSchema = z.object({
  risk: fallback(z.string(), "all").default("all"),
  type: fallback(z.string(), "all").default("all"),
});

export const Route = createFileRoute("/alerts")({
  validateSearch: zodValidator(searchSchema),
  head: () => ({
    meta: [
      { title: "Alerts — Honeywell Technologies" },
      { name: "description", content: "All anomaly alerts with SHAP-style explanations and score breakdowns." },
      { property: "og:title", content: "Alerts — Honeywell Technologies" },
      { property: "og:description", content: "All anomaly alerts with SHAP-style explanations." },
    ],
  }),
  component: AlertsPage,
});

const SEVERITIES: (RiskSeverity | "all")[] = ["all", "critical", "high", "medium", "low"];
const TYPES: (AttackType | "all")[] = [
  "all",
  "Brute Force",
  "Impossible Travel",
  "Device Spoofing",
  "Credential Stuffing",
  "Insider Threat",
  "Lateral Movement",
  "Low-and-Slow Exfiltration",
  "Insider Drift",
];

function normalizeSev(v: string): RiskSeverity | "all" {
  return (SEVERITIES as string[]).includes(v) ? (v as RiskSeverity | "all") : "all";
}
function normalizeType(v: string): AttackType | "all" {
  return (TYPES as string[]).includes(v) ? (v as AttackType | "all") : "all";
}

function AlertsPage() {
  const { data, isLoading } = useQuery({ queryKey: ["alerts"], queryFn: () => api.alerts() });
  const search = Route.useSearch();
  const navigate = useNavigate({ from: "/alerts" });
  const sev = normalizeSev(search.risk);
  const type = normalizeType(search.type);
  const [openId, setOpenId] = useState<string | null>(null);

  if (isLoading || !data) return <AppShell><div className="text-muted-foreground">Loading…</div></AppShell>;

  const filtered = data.alerts.filter(
    (a) => (sev === "all" || a.severity === sev) && (type === "all" || a.attack_type === type),
  );

  const setSev = (v: RiskSeverity | "all") =>
    navigate({ search: (prev: { risk: string; type: string }) => ({ ...prev, risk: v }) });
  const setType = (v: AttackType | "all") =>
    navigate({ search: (prev: { risk: string; type: string }) => ({ ...prev, type: v }) });

  const hasFilters = sev !== "all" || type !== "all";

  return (
    <AppShell>
      <h1 className="text-2xl font-semibold tracking-tight">Alerts</h1>
      <p className="text-sm text-muted-foreground mb-6">
        Every alert includes an explainable risk breakdown and top contributing signals.
      </p>

      <div className="flex flex-wrap gap-3 mb-4">
        <FilterGroup label="Severity" values={SEVERITIES} value={sev} onChange={setSev} />
        <FilterGroup label="Attack type" values={TYPES} value={type} onChange={setType} />
      </div>

      {hasFilters && (
        <div className="flex flex-wrap items-center gap-2 mb-4 text-xs">
          <span className="text-muted-foreground uppercase tracking-wider">Active filters:</span>
          {sev !== "all" && (
            <FilterChip label={`Severity: ${sev}`} onClear={() => setSev("all")} />
          )}
          {type !== "all" && (
            <FilterChip label={`Type: ${type}`} onClear={() => setType("all")} />
          )}
          <button
            onClick={() => navigate({ search: { risk: "all", type: "all" } })}
            className="text-muted-foreground hover:text-foreground underline underline-offset-2"
          >
            Clear all
          </button>
          <span className="ml-auto text-muted-foreground">
            {filtered.length} of {data.alerts.length}
          </span>
        </div>
      )}

      <div className="rounded-xl border border-border bg-card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-muted-foreground">
            <tr className="border-b border-border">
              <th className="px-5 py-3 font-medium">User</th>
              <th className="px-5 py-3 font-medium">Attack</th>
              <th className="px-5 py-3 font-medium">Risk</th>
              <th className="px-5 py-3 font-medium">Resource</th>
              <th className="px-5 py-3 font-medium">Location</th>
              <th className="px-5 py-3 font-medium">When</th>
              <th className="w-10" />
            </tr>
          </thead>
          <tbody>
            {filtered.map((a) => (
              <AlertRow
                key={a.id}
                alert={a}
                open={openId === a.id}
                onToggle={() => setOpenId(openId === a.id ? null : a.id)}
              />
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="p-8 text-center text-muted-foreground">
                  No alerts match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </AppShell>
  );
}

function FilterChip({ label, onClear }: { label: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-primary bg-primary/10 text-primary px-2.5 py-1">
      {label}
      <button onClick={onClear} className="hover:opacity-70" aria-label="Clear filter">
        <X className="h-3 w-3" />
      </button>
    </span>
  );
}

function FilterGroup<T extends string>({
  label,
  values,
  value,
  onChange,
}: {
  label: string;
  values: readonly T[];
  value: T;
  onChange: (v: T) => void;
}) {
  return (
    <div>
      <div className="text-xs uppercase text-muted-foreground mb-1.5">{label}</div>
      <div className="flex flex-wrap gap-1.5">
        {values.map((v) => (
          <button
            key={v}
            onClick={() => onChange(v)}
            className={`rounded-full border px-3 py-1 text-xs capitalize transition-colors ${
              value === v
                ? "border-primary bg-primary/10 text-primary"
                : "border-border text-muted-foreground hover:text-foreground"
            }`}
          >
            {v}
          </button>
        ))}
      </div>
    </div>
  );
}

function AlertRow({
  alert,
  open,
  onToggle,
}: {
  alert: Alert;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <tr className="border-b border-border/50 hover:bg-accent/30 cursor-pointer" onClick={onToggle}>
        <td className="px-5 py-3">
          <Link
            to="/users/$id"
            params={{ id: alert.entity_id }}
            className="font-medium hover:text-primary"
            onClick={(e) => e.stopPropagation()}
          >
            {alert.entity_id}
          </Link>
        </td>
        <td className="px-5 py-3">{alert.attack_type}</td>
        <td className="px-5 py-3">
          <RiskBadge severity={alert.severity} risk={alert.risk} />
        </td>
        <td className="px-5 py-3 text-muted-foreground">{alert.resource_accessed}</td>
        <td className="px-5 py-3 text-muted-foreground">{alert.geo_location}</td>
        <td className="px-5 py-3 text-muted-foreground">
          {new Date(alert.timestamp).toLocaleString()}
        </td>
        <td className="px-5 py-3">
          <ChevronDown className={`h-4 w-4 transition-transform ${open ? "rotate-180" : ""}`} />
        </td>
      </tr>
      {open && (
        <tr className="bg-background/40 border-b border-border/50">
          <td colSpan={7} className="px-5 py-5">
            <div className="grid gap-6 md:grid-cols-2">
              <div>
                <h3 className="text-xs uppercase tracking-wider text-muted-foreground mb-3">
                  Why this alert (SHAP)
                </h3>
                <ul className="space-y-2">
                  {alert.reasons.map((r) => (
                    <li key={r} className="flex items-start gap-2 text-sm">
                      <span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-primary flex-shrink-0" />
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <h3 className="text-xs uppercase tracking-wider text-muted-foreground mb-3">
                  Risk breakdown
                </h3>
                <ScoreBar label="Anomaly (Isolation Forest)" value={alert.anomaly_score} weight={0.4} />
                <ScoreBar label="Sequence (LSTM)" value={alert.sequence_score} weight={0.3} />
                <ScoreBar label="Attack prob. (XGBoost)" value={alert.attack_probability} weight={0.3} />
                <div className="mt-4 pt-3 border-t border-border flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">Composite risk</span>
                  <span className="text-lg font-semibold">{Math.round(alert.risk * 100)}%</span>
                </div>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function ScoreBar({ label, value, weight }: { label: string; value: number; weight: number }) {
  return (
    <div className="mb-3">
      <div className="flex justify-between text-xs mb-1">
        <span className="text-muted-foreground">
          {label} <span className="opacity-60">×{weight}</span>
        </span>
        <span className="font-mono">{Math.round(value * 100)}%</span>
      </div>
      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
        <div className="h-full bg-primary" style={{ width: `${value * 100}%` }} />
      </div>
    </div>
  );
}
