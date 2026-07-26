// Shared API contract — mirrors the Python FastAPI backend responses.
// Keep field names identical on both sides so the Python service is a drop-in.

export type AttackType =
  | "Brute Force"
  | "Impossible Travel"
  | "Device Spoofing"
  | "Credential Stuffing"
  | "Insider Threat"
  | "Lateral Movement"
  | "Low-and-Slow Exfiltration"
  | "Insider Drift"
  | "Normal";

export type RiskSeverity = "critical" | "high" | "medium" | "low";

export interface LogRow {
  entity_id: string;
  entity_type: "user" | "service";
  timestamp: string;
  source_ip: string;
  geo_location: string;
  resource_accessed: string;
  auth_method: "Password" | "MFA" | "SSO";
  session_duration: number;
  command_sequence: string;
  device_fingerprint: string;
  label: "normal" | "attack";
}

export interface Alert {
  id: string;
  entity_id: string;
  timestamp: string;
  attack_type: AttackType;
  risk: number; // 0-1
  severity: RiskSeverity;
  anomaly_score: number;
  sequence_score: number;
  attack_probability: number;
  reasons: string[]; // SHAP-style explanations
  source_ip: string;
  geo_location: string;
  device_fingerprint: string;
  resource_accessed: string;
}

export interface AttackTypeStat {
  type: AttackType;
  count: number;
}

export interface DashboardResponse {
  totalLogs: number;
  alertCount: number;
  criticalUsers: number;
  attackTypes: AttackTypeStat[];
  recentAlerts: Alert[];
  topRiskyUsers: { entity_id: string; risk: number; attack_type: AttackType }[];
}

export interface PredictRequest {
  rows: LogRow[];
}

export interface PredictResponse {
  alerts: Alert[];
  processed: number;
  avgRisk: number;
}

export interface Prediction {
  row_index: number;
  entity_id: string;
  timestamp: string;
  predicted_attack_type: AttackType;
  risk: number;
  severity: RiskSeverity;
  is_alert: boolean;
  shap_summary: string[];
}

export interface UploadResponse {
  filename: string;
  parsedRows: number;
  alerts: Alert[];
  predictions: Prediction[];
  avgRisk: number;
}

export interface UserProfile {
  entity_id: string;
  normal_login_time: string;
  normal_device: string;
  normal_location: string;
  total_sessions: number;
  avg_session_duration: number;
  history: LogRow[];
  behavior_sequence: string[];
}
