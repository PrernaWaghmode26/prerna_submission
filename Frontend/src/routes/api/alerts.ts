import { createFileRoute } from "@tanstack/react-router";
import { MOCK_ALERTS } from "@/lib/mock-data";
import { jsonResponse, optionsResponse } from "@/lib/cors";

export const Route = createFileRoute("/api/alerts")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const url = new URL(request.url);
        const risk = url.searchParams.get("risk");
        const type = url.searchParams.get("type");
        let alerts = MOCK_ALERTS;
        if (risk) alerts = alerts.filter((a) => a.severity === risk);
        if (type) alerts = alerts.filter((a) => a.attack_type === type);
        return jsonResponse({ alerts });
      },
      OPTIONS: async () => optionsResponse(),
    },
  },
});
