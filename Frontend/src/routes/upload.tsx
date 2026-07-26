import { createFileRoute } from "@tanstack/react-router";
import { useRef, useState } from "react";
import { UploadCloud, FileSpreadsheet, CheckCircle2, Loader2, X } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { RiskBadge } from "@/components/RiskBadge";
import type { UploadResponse } from "@/lib/api-types";

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";


export const Route = createFileRoute("/upload")({
  head: () => ({
    meta: [
      { title: "Upload Logs — Honeywell Technologies" },
      { name: "description", content: "Upload an .xlsx log file to detect anomalies and classify attacks." },
      { property: "og:title", content: "Upload Logs — Honeywell Technologies" },
      { property: "og:description", content: "Detect anomalies from your own Excel log exports." },
    ],
  }),
  component: UploadPage,
});

function UploadPage() {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<UploadResponse | null>(null);
  const [progress, setProgress] = useState(0);
  const [phase, setPhase] = useState<"idle" | "uploading" | "analyzing" | "done">("idle");
  const [error, setError] = useState<string | null>(null);
  const xhrRef = useRef<XMLHttpRequest | null>(null);

  const loading = phase === "uploading" || phase === "analyzing";

  function reset() {
    setResult(null);
    setError(null);
    setProgress(0);
    setPhase("idle");
  }

  function cancel() {
    xhrRef.current?.abort();
    xhrRef.current = null;
    reset();
  }

  async function submit() {
    if (!file) return;
    reset();
    setPhase("uploading");

    const fd = new FormData();
    fd.append("file", file);

    await new Promise<void>((resolve) => {
      const xhr = new XMLHttpRequest();
      xhrRef.current = xhr;
      xhr.open("POST", `${BASE}/api/upload-excel`);
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) {
          const pct = Math.round((e.loaded / e.total) * 100);
          setProgress(pct);
          if (pct >= 100) setPhase("analyzing");
        }
      };
      xhr.onload = () => {
        xhrRef.current = null;
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            setResult(JSON.parse(xhr.responseText) as UploadResponse);
            setPhase("done");
          } catch {
            setError("Invalid server response");
            setPhase("idle");
          }
        } else {
          setError(`Upload failed: ${xhr.status}`);
          setPhase("idle");
        }
        resolve();
      };
      xhr.onerror = () => {
        xhrRef.current = null;
        setError("Network error");
        setPhase("idle");
        resolve();
      };
      xhr.onabort = () => resolve();
      xhr.send(fd);
    });
  }

  return (
    <AppShell>
      <h1 className="text-2xl font-semibold tracking-tight">Upload Log File</h1>
      <p className="text-sm text-muted-foreground mb-6">
        Drop an <code className="text-primary">.xlsx</code> export from your SIEM. The API parses rows and runs the
        anomaly + attack classifier pipeline.
      </p>

      <label
        htmlFor="file"
        className="flex flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed border-border bg-card p-10 text-center cursor-pointer hover:border-primary/50 transition-colors"
      >
        <UploadCloud className="h-10 w-10 text-primary" />
        <div>
          <div className="font-medium">
            {file ? file.name : "Click to select an Excel file"}
          </div>
          <div className="text-xs text-muted-foreground mt-1">
            {file ? `${(file.size / 1024).toFixed(1)} KB` : ".xlsx up to 10 MB"}
          </div>
        </div>
        <input
          id="file"
          type="file"
          accept=".xlsx,.xls"
          className="hidden"
          disabled={loading}
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            reset();
          }}
        />
      </label>

      {loading && (
        <div className="mt-4 rounded-xl border border-border bg-card p-4">
          <div className="flex items-center justify-between text-sm">
            <div className="flex items-center gap-2 font-medium">
              <Loader2 className="h-4 w-4 animate-spin text-primary" />
              {phase === "uploading" ? `Uploading… ${progress}%` : "Analyzing rows & scoring alerts…"}
            </div>
            <button
              onClick={cancel}
              className="flex items-center gap-1 text-xs text-muted-foreground hover:text-destructive"
            >
              <X className="h-3 w-3" /> Cancel
            </button>
          </div>
          <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-muted">
            <div
              className={`h-full bg-primary transition-all duration-200 ${
                phase === "analyzing" ? "animate-pulse" : ""
              }`}
              style={{ width: phase === "analyzing" ? "100%" : `${progress}%` }}
            />
          </div>
          <div className="mt-2 text-xs text-muted-foreground">
            {phase === "uploading"
              ? "Streaming file to /api/upload-excel"
              : "Server is parsing the workbook and running the detection pipeline"}
          </div>
        </div>
      )}

      <div className="mt-4 flex items-center gap-3">
        <button
          onClick={submit}
          disabled={!file || loading}
          className="inline-flex items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground disabled:opacity-50 hover:opacity-90"
        >
          {loading && <Loader2 className="h-4 w-4 animate-spin" />}
          {phase === "uploading" ? "Uploading…" : phase === "analyzing" ? "Analyzing…" : "Run detection"}
        </button>
        {error && <span className="text-sm text-destructive">{error}</span>}
      </div>


      {result && (
        <div className="mt-8 space-y-4">
          <div className="grid gap-4 md:grid-cols-3">
            <Stat icon={FileSpreadsheet} label="File" value={result.filename} />
            <Stat icon={CheckCircle2} label="Rows parsed" value={result.parsedRows.toLocaleString()} />
            <Stat
              icon={CheckCircle2}
              label="Avg risk"
              value={`${Math.round(result.avgRisk * 100)}%`}
            />
          </div>

          <div className="rounded-xl border border-border bg-card overflow-hidden">
            <div className="p-5 border-b border-border">
              <h2 className="text-xs uppercase tracking-wider text-muted-foreground">
                Detected alerts ({result.alerts.length})
              </h2>
            </div>
            <table className="w-full text-sm">
              <thead className="text-left text-xs uppercase text-muted-foreground">
                <tr className="border-b border-border">
                  <th className="px-5 py-3 font-medium">User</th>
                  <th className="px-5 py-3 font-medium">Attack</th>
                  <th className="px-5 py-3 font-medium">Risk</th>
                  <th className="px-5 py-3 font-medium">Resource</th>
                  <th className="px-5 py-3 font-medium">Location</th>
                </tr>
              </thead>
              <tbody>
                {result.alerts.slice(0, 20).map((a) => (
                  <tr key={a.id} className="border-b border-border/50 last:border-0">
                    <td className="px-5 py-2.5 font-medium">{a.entity_id}</td>
                    <td className="px-5 py-2.5">{a.attack_type}</td>
                    <td className="px-5 py-2.5">
                      <RiskBadge severity={a.severity} risk={a.risk} />
                    </td>
                    <td className="px-5 py-2.5 text-muted-foreground">{a.resource_accessed}</td>
                    <td className="px-5 py-2.5 text-muted-foreground">{a.geo_location}</td>
                  </tr>
                ))}
                {result.alerts.length === 0 && (
                  <tr>
                    <td colSpan={5} className="p-6 text-center text-muted-foreground">
                      No anomalies detected. Everything looks normal.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="rounded-xl border border-border bg-card overflow-hidden">
            <div className="p-5 border-b border-border flex items-center justify-between">
              <h2 className="text-xs uppercase tracking-wider text-muted-foreground">
                Per-row predictions ({result.predictions.length})
              </h2>
              <span className="text-xs text-muted-foreground">
                Showing top {Math.min(50, result.predictions.length)} by risk
              </span>
            </div>
            <div className="max-h-[520px] overflow-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase text-muted-foreground sticky top-0 bg-card">
                  <tr className="border-b border-border">
                    <th className="px-5 py-3 font-medium">#</th>
                    <th className="px-5 py-3 font-medium">User</th>
                    <th className="px-5 py-3 font-medium">Predicted Attack</th>
                    <th className="px-5 py-3 font-medium">Risk</th>
                    <th className="px-5 py-3 font-medium">SHAP Explanation</th>
                  </tr>
                </thead>
                <tbody>
                  {[...result.predictions]
                    .sort((a, b) => b.risk - a.risk)
                    .slice(0, 50)
                    .map((p) => (
                      <tr
                        key={p.row_index}
                        className="border-b border-border/50 last:border-0 align-top"
                      >
                        <td className="px-5 py-2.5 text-muted-foreground">{p.row_index}</td>
                        <td className="px-5 py-2.5 font-medium">{p.entity_id}</td>
                        <td className="px-5 py-2.5">
                          <span
                            className={
                              p.predicted_attack_type === "Normal"
                                ? "text-muted-foreground"
                                : "font-medium"
                            }
                          >
                            {p.predicted_attack_type}
                          </span>
                        </td>
                        <td className="px-5 py-2.5">
                          <RiskBadge severity={p.severity} risk={p.risk} />
                        </td>
                        <td className="px-5 py-2.5 text-muted-foreground">
                          <ul className="list-disc pl-4 space-y-0.5">
                            {p.shap_summary.map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                        </td>
                      </tr>
                    ))}
                  {result.predictions.length === 0 && (
                    <tr>
                      <td colSpan={5} className="p-6 text-center text-muted-foreground">
                        No rows parsed.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

    </AppShell>
  );
}

function Stat({
  icon: Icon,
  label,
  value,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: string;
}) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs uppercase tracking-wider text-muted-foreground">{label}</span>
        <Icon className="h-4 w-4 text-primary" />
      </div>
      <div className="mt-2 text-sm font-medium truncate">{value}</div>
    </div>
  );
}
