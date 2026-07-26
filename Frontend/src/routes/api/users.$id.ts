import { createFileRoute } from "@tanstack/react-router";
import { buildUserProfile } from "@/lib/mock-data";
import { jsonResponse, optionsResponse } from "@/lib/cors";

export const Route = createFileRoute("/api/users/$id")({
  server: {
    handlers: {
      GET: async ({ params }) => jsonResponse(buildUserProfile(params.id)),
      OPTIONS: async () => optionsResponse(),
    },
  },
});
