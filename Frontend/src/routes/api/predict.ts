import { createFileRoute } from "@tanstack/react-router";
import { scoreRows } from "@/lib/mock-data";
import { jsonResponse, optionsResponse } from "@/lib/cors";
import type { LogRow } from "@/lib/api-types";

export const Route = createFileRoute("/api/predict")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const body = (await request.json()) as { rows?: LogRow[] };
        const rows = Array.isArray(body?.rows) ? body.rows : [];
        const alerts = scoreRows(rows);
        const avgRisk = alerts.length
          ? alerts.reduce((s, a) => s + a.risk, 0) / alerts.length
          : 0;
        return jsonResponse({ alerts, processed: rows.length, avgRisk });
      },
      OPTIONS: async () => optionsResponse(),
    },
  },
});
