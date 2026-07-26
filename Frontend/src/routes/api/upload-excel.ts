import { createFileRoute } from "@tanstack/react-router";
import * as XLSX from "xlsx";
import { predictRows } from "@/lib/mock-data";
import { jsonResponse, optionsResponse } from "@/lib/cors";
import type { LogRow } from "@/lib/api-types";

export const Route = createFileRoute("/api/upload-excel")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const form = await request.formData();
        const file = form.get("file");
        if (!(file instanceof File)) {
          return jsonResponse({ error: "No file provided" }, 400);
        }
        const buf = await file.arrayBuffer();
        const wb = XLSX.read(buf, { type: "array" });
        const sheet = wb.Sheets[wb.SheetNames[0]];
        const rows = XLSX.utils.sheet_to_json<LogRow>(sheet);
        const { alerts, predictions } = predictRows(rows);
        const avgRisk = predictions.length
          ? predictions.reduce((s, p) => s + p.risk, 0) / predictions.length
          : 0;
        return jsonResponse({
          filename: file.name,
          parsedRows: rows.length,
          alerts,
          predictions,
          avgRisk,
        });
      },
      OPTIONS: async () => optionsResponse(),
    },
  },
});
