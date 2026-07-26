import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { api } from "@/lib/api-client";

export const Route = createFileRoute("/users/$id")({
  head: ({ params }) => ({
    meta: [
      { title: `${params.id} — Honeywell Technologies` },
      { name: "description", content: `Behavioral profile and session history for ${params.id}.` },
      { property: "og:title", content: `${params.id} — Honeywell Technologies` },
      { property: "og:description", content: `Behavioral profile for ${params.id}.` },
    ],
  }),
  component: UserPage,
});

function UserPage() {
  const { id } = Route.useParams();
  const { data, isLoading } = useQuery({ queryKey: ["user", id], queryFn: () => api.user(id) });
  if (isLoading || !data) return <AppShell><div className="text-muted-foreground">Loading…</div></AppShell>;


  return (
    <AppShell>
      <Link to="/alerts" className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground mb-4">
        <ArrowLeft className="h-4 w-4" /> Back to alerts
      </Link>
      <h1 className="text-2xl font-semibold tracking-tight">{data.entity_id}</h1>
      <p className="text-sm text-muted-foreground mb-6">Behavioral baseline & session history</p>

      <div className="grid gap-4 md:grid-cols-4">
        <Stat label="Normal login" value={data.normal_login_time} />
        <Stat label="Normal device" value={data.normal_device} />
        <Stat label="Normal location" value={data.normal_location} />
        <Stat label="Avg session" value={`${data.avg_session_duration}m`} />
      </div>

      <div className="mt-6 rounded-xl border border-border bg-card p-5">
        <h2 className="text-xs uppercase tracking-wider text-muted-foreground mb-3">
          Typical behavior sequence
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          {data.behavior_sequence.map((step, i) => (
            <div key={i} className="flex items-center gap-2">
              <span className="rounded-md bg-accent px-3 py-1 text-sm">{step}</span>
              {i < data.behavior_sequence.length - 1 && (
                <span className="text-muted-foreground">→</span>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-border bg-card overflow-hidden">
        <div className="p-5 border-b border-border">
          <h2 className="text-xs uppercase tracking-wider text-muted-foreground">
            Recent sessions ({data.total_sessions})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-5 py-3 font-medium">Timestamp</th>
                <th className="px-5 py-3 font-medium">Resource</th>
                <th className="px-5 py-3 font-medium">Location</th>
                <th className="px-5 py-3 font-medium">Device</th>
                <th className="px-5 py-3 font-medium">Duration</th>
                <th className="px-5 py-3 font-medium">Auth</th>
              </tr>
            </thead>
            <tbody>
              {data.history.map((h, i) => (
                <tr key={i} className="border-b border-border/50 last:border-0">
                  <td className="px-5 py-2.5 text-muted-foreground font-mono text-xs">
                    {new Date(h.timestamp).toLocaleString()}
                  </td>
                  <td className="px-5 py-2.5">{h.resource_accessed}</td>
                  <td className="px-5 py-2.5">{h.geo_location}</td>
                  <td className="px-5 py-2.5">{h.device_fingerprint}</td>
                  <td className="px-5 py-2.5">{h.session_duration}m</td>
                  <td className="px-5 py-2.5">{h.auth_method}</td>
                </tr>
              ))}
              {data.history.length === 0 && (
                <tr>
                  <td colSpan={6} className="p-6 text-center text-muted-foreground">
                    No sessions found for this user.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1.5 text-sm font-medium">{value}</div>
    </div>
  );
}
