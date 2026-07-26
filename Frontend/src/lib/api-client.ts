import type {
  Alert,
  DashboardResponse,
  PredictRequest,
  PredictResponse,
  UploadResponse,
  UserProfile,
} from "./api-types";

// Point at your Python FastAPI backend by setting VITE_API_BASE_URL.
// Falls back to the built-in TanStack API routes.
const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, init);
  if (!res.ok) throw new Error(`${path} failed: ${res.status}`);
  return res.json() as Promise<T>;
}

export const api = {
  dashboard: () => json<DashboardResponse>("/api/dashboard"),
  alerts: (params?: { risk?: string; type?: string }) => {
    const qs = new URLSearchParams();
    if (params?.risk) qs.set("risk", params.risk);
    if (params?.type) qs.set("type", params.type);
    const q = qs.toString();
    return json<{ alerts: Alert[] }>(`/api/alerts${q ? `?${q}` : ""}`);
  },
  user: (id: string) => json<UserProfile>(`/api/users/${encodeURIComponent(id)}`),
  predict: (body: PredictRequest) =>
    json<PredictResponse>("/api/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  uploadExcel: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return json<UploadResponse>("/api/upload-excel", { method: "POST", body: fd });
  },
};
