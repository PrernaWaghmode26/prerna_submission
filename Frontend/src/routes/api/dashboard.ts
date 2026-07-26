import { createFileRoute } from "@tanstack/react-router";
import { buildDashboard } from "@/lib/mock-data";
import { jsonResponse, optionsResponse } from "@/lib/cors";

export const Route = createFileRoute("/api/dashboard")({
  server: {
    handlers: {
      GET: async () => jsonResponse(buildDashboard()),
      OPTIONS: async () => optionsResponse(),
    },
  },
});
