import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import { Activity, AlertTriangle, Users, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { RiskBadge } from "@/components/RiskBadge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api } from "@/lib/api-client";
import type { AttackType } from "@/lib/api-types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Dashboard — Honeywell Technologies" },
      { name: "description", content: "Live overview of anomaly alerts, attack types, and top risky users." },
      { property: "og:title", content: "Dashboard — Honeywell Technologies" },
      { property: "og:description", content: "Live overview of anomaly alerts, attack types, and top risky users." },
    ],
  }),
  component: DashboardPage,
});

function KpiCard({
  label,
  value,
  icon: Icon,
  hint,
  interactive,
}: {
  label: string;
  value: string | number;
  icon: React.ComponentType<{ className?: string }>;
  hint?: string;
  interactive?: boolean;
}) {
  return (
    <div
      className={`rounded-xl border border-border bg-card p-5 transition-colors ${
        interactive ? "hover:border-primary/60 hover:bg-accent/40 cursor-pointer" : ""
      }`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs uppercase tracking-wider text-muted-foreground">{label}</span>
        <Icon className="h-4 w-4 text-primary" />
      </div>
      <div className="mt-3 text-3xl font-semibold">{value}</div>
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </div>
  );
}

function DashboardPage() {
  const { data, isLoading } = useQuery({ queryKey: ["dashboard"], queryFn: () => api.dashboard() });
  if (isLoading || !data) return <AppShell><div className="text-muted-foreground">Loading…</div></AppShell>;

  return (
    <AppShell>
      <div className="flex items-end justify-between mb-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Security Overview</h1>
          <p className="text-sm text-muted-foreground">
            Real-time behavioral anomaly detection across users and services.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Link to="/alerts" search={{ risk: "all", type: "all" }}>
          <KpiCard label="Total Logs" value={data.totalLogs.toLocaleString()} icon={Activity} hint="View all activity →" interactive />
        </Link>
        <Link to="/alerts" search={{ risk: "all", type: "all" }}>
          <KpiCard label="Active Alerts" value={data.alertCount} icon={AlertTriangle} hint="View unresolved →" interactive />
        </Link>
        <Link to="/alerts" search={{ risk: "critical", type: "all" }}>
          <KpiCard label="Critical Users" value={data.criticalUsers} icon={Users} hint="Filter risk: critical →" interactive />
        </Link>
        <Popover>
          <PopoverTrigger asChild>
            <button className="text-left">
              <KpiCard label="Attack Types" value={data.attackTypes.length} icon={ShieldAlert} hint="Pick a type to filter →" interactive />
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-56 p-1">
            <div className="text-xs uppercase tracking-wider text-muted-foreground px-2 py-1.5">
              Filter alerts by type
            </div>
            {data.attackTypes.map((t) => (
              <Link
                key={t.type}
                to="/alerts"
                search={{ risk: "all", type: t.type as AttackType }}
                className="flex items-center justify-between rounded-md px-2 py-1.5 text-sm hover:bg-accent"
              >
                <span>{t.type}</span>
                <span className="text-xs text-muted-foreground font-mono">{t.count}</span>
              </Link>
            ))}
          </PopoverContent>
        </Popover>
      </div>


      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-border bg-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">
              Attack distribution
            </h2>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.attackTypes}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border)" />
                <XAxis dataKey="type" tick={{ fill: "var(--color-muted-foreground)", fontSize: 11 }} />
                <YAxis tick={{ fill: "var(--color-muted-foreground)", fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    background: "var(--color-popover)",
                    border: "1px solid var(--color-border)",
                    borderRadius: 8,
                    color: "var(--color-foreground)",
                  }}
                />
                <Bar dataKey="count" fill="var(--color-primary)" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-border bg-card p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-muted-foreground">
            Top risky users
          </h2>
          <ul className="space-y-3">
            {data.topRiskyUsers.map((u) => (
              <li key={u.entity_id} className="flex items-center justify-between">
                <Link
                  to="/users/$id"
                  params={{ id: u.entity_id }}
                  className="text-sm font-medium hover:text-primary"
                >
                  {u.entity_id}
                </Link>
                <div className="flex items-center gap-2">
                  <span className="text-xs text-muted-foreground">{u.attack_type}</span>
                  <span className="text-sm font-mono text-high">{Math.round(u.risk * 100)}%</span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-border bg-card">
        <div className="flex items-center justify-between p-5 border-b border-border">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">
            Recent alerts
          </h2>
          <Link to="/alerts" className="text-xs text-primary hover:underline">
            View all →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-5 py-3 font-medium">User</th>
                <th className="px-5 py-3 font-medium">Attack</th>
                <th className="px-5 py-3 font-medium">Risk</th>
                <th className="px-5 py-3 font-medium">Location</th>
                <th className="px-5 py-3 font-medium">When</th>
              </tr>
            </thead>
            <tbody>
              {data.recentAlerts.map((a) => (
                <tr key={a.id} className="border-b border-border/50 last:border-0">
                  <td className="px-5 py-3">
                    <Link to="/users/$id" params={{ id: a.entity_id }} className="font-medium hover:text-primary">
                      {a.entity_id}
                    </Link>
                  </td>
                  <td className="px-5 py-3">{a.attack_type}</td>
                  <td className="px-5 py-3">
                    <RiskBadge severity={a.severity} risk={a.risk} />
                  </td>
                  <td className="px-5 py-3 text-muted-foreground">{a.geo_location}</td>
                  <td className="px-5 py-3 text-muted-foreground">
                    {new Date(a.timestamp).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
