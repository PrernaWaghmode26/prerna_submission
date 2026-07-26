import type {
  Alert,
  AttackType,
  DashboardResponse,
  LogRow,
  Prediction,
  RiskSeverity,
  UserProfile,
} from "./api-types";

const ATTACK_TYPES: AttackType[] = [
  "Brute Force",
  "Impossible Travel",
  "Device Spoofing",
  "Credential Stuffing",
  "Insider Threat",
];

const LOCATIONS = ["Pune, IN", "Mumbai, IN", "Moscow, RU", "Beijing, CN", "Lagos, NG", "Berlin, DE", "Austin, US", "Sao Paulo, BR"];
const RESOURCES = ["HR", "Finance", "GitHub", "Database", "Payroll", "AdminPanel", "Vault"];
const DEVICES = ["Windows-Chrome", "Mac-Safari", "Linux-Firefox", "Android-Chrome", "iOS-Safari", "Unknown-Bot"];
const AUTH: LogRow["auth_method"][] = ["Password", "MFA", "SSO"];

const REASON_BANK: Record<Exclude<AttackType, "Normal">, string[]> = {
  "Brute Force": [
    "42 failed logins in 5 minutes",
    "Multiple password attempts from same IP",
    "Rapid sequential auth requests",
    "No MFA used",
  ],
  "Impossible Travel": [
    "Login from Pune, then Moscow within 12 minutes",
    "Geo-velocity exceeds 900 km/h",
    "Two distinct ASN networks in one session",
    "New country never seen for this user",
  ],
  "Device Spoofing": [
    "Unknown device fingerprint",
    "User-Agent inconsistent with prior sessions",
    "TLS fingerprint mismatch",
    "Headless browser signature detected",
  ],
  "Credential Stuffing": [
    "Credentials appear in known breach list",
    "Login pattern matches botnet timing",
    "Same IP tried 18 different accounts",
    "Missing typical browser headers",
  ],
  "Insider Threat": [
    "Accessed sensitive resource outside normal role",
    "Downloaded 2.3 GB from Finance at 03:14",
    "Session duration 4x above baseline",
    "First-time access to Vault resource",
  ],
};

// Seeded RNG for stable demo data across reloads.
function mulberry32(seed: number) {
  return () => {
    let t = (seed += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = mulberry32(42);
const pick = <T,>(arr: T[]) => arr[Math.floor(rand() * arr.length)];
const int = (min: number, max: number) => Math.floor(rand() * (max - min + 1)) + min;

function severity(risk: number): RiskSeverity {
  if (risk >= 0.85) return "critical";
  if (risk >= 0.65) return "high";
  if (risk >= 0.4) return "medium";
  return "low";
}

function fakeIP() {
  return `${int(1, 223)}.${int(0, 255)}.${int(0, 255)}.${int(1, 254)}`;
}

function fakeTimestamp(daysAgo = 7) {
  const now = Date.now();
  const past = now - int(0, daysAgo * 24 * 60) * 60_000;
  return new Date(past).toISOString();
}

function generateLogs(count: number): LogRow[] {
  const rows: LogRow[] = [];
  for (let i = 0; i < count; i++) {
    const isAttack = rand() < 0.12;
    rows.push({
      entity_id: `U${int(100, 260)}`,
      entity_type: "user",
      timestamp: fakeTimestamp(),
      source_ip: fakeIP(),
      geo_location: pick(LOCATIONS),
      resource_accessed: pick(RESOURCES),
      auth_method: pick(AUTH),
      session_duration: int(3, 180),
      command_sequence: isAttack
        ? "login->finance->database->download->logout"
        : "login->hr->payroll->logout",
      device_fingerprint: pick(DEVICES),
      label: isAttack ? "attack" : "normal",
    });
  }
  return rows;
}

function generateAlerts(count: number): Alert[] {
  const alerts: Alert[] = [];
  for (let i = 0; i < count; i++) {
    const attack_type = pick(ATTACK_TYPES);
    const anomaly_score = 0.5 + rand() * 0.5;
    const sequence_score = 0.4 + rand() * 0.6;
    const attack_probability = 0.5 + rand() * 0.5;
    const risk =
      0.4 * anomaly_score + 0.3 * sequence_score + 0.3 * attack_probability;
    const bank = REASON_BANK[attack_type as Exclude<AttackType, "Normal">];
    const reasonCount = int(2, 4);
    const reasons = [...bank].sort(() => rand() - 0.5).slice(0, reasonCount);
    alerts.push({
      id: `A${1000 + i}`,
      entity_id: `U${int(100, 260)}`,
      timestamp: fakeTimestamp(3),
      attack_type,
      risk: Math.min(1, risk),
      severity: severity(risk),
      anomaly_score,
      sequence_score,
      attack_probability,
      reasons,
      source_ip: fakeIP(),
      geo_location: pick(LOCATIONS),
      device_fingerprint: pick(DEVICES),
      resource_accessed: pick(RESOURCES),
    });
  }
  return alerts.sort((a, b) => b.risk - a.risk);
}

export const MOCK_LOGS: LogRow[] = generateLogs(1240);
export const MOCK_ALERTS: Alert[] = generateAlerts(28);

export function predictRows(rows: LogRow[]): { alerts: Alert[]; predictions: Prediction[] } {
  const alerts: Alert[] = [];
  const predictions: Prediction[] = [];
  rows.forEach((r, idx) => {
    const suspicious =
      r.label === "attack" ||
      r.command_sequence.includes("download") ||
      r.session_duration > 120 ||
      /RU|CN|NG/.test(r.geo_location);
    const anomaly_score = suspicious ? 0.55 + rand() * 0.4 : rand() * 0.35;
    const sequence_score = suspicious ? 0.5 + rand() * 0.45 : rand() * 0.4;
    const attack_probability = suspicious ? 0.55 + rand() * 0.4 : rand() * 0.3;
    const risk = Math.min(
      1,
      0.4 * anomaly_score + 0.3 * sequence_score + 0.3 * attack_probability,
    );
    const attack_type: AttackType = suspicious ? pick(ATTACK_TYPES) : "Normal";
    const sev = severity(risk);
    const is_alert = suspicious && risk >= 0.4;
    const shap_summary =
      attack_type === "Normal"
        ? ["Behavior consistent with user baseline", "No geo/device anomalies"]
        : [...REASON_BANK[attack_type as Exclude<AttackType, "Normal">]]
            .sort(() => rand() - 0.5)
            .slice(0, 3);

    predictions.push({
      row_index: idx,
      entity_id: r.entity_id,
      timestamp: r.timestamp,
      predicted_attack_type: attack_type,
      risk,
      severity: sev,
      is_alert,
      shap_summary,
    });

    if (is_alert) {
      alerts.push({
        id: `P${Date.now()}-${idx}`,
        entity_id: r.entity_id,
        timestamp: r.timestamp,
        attack_type,
        risk,
        severity: sev,
        anomaly_score,
        sequence_score,
        attack_probability,
        reasons: shap_summary,
        source_ip: r.source_ip,
        geo_location: r.geo_location,
        device_fingerprint: r.device_fingerprint,
        resource_accessed: r.resource_accessed,
      });
    }
  });
  return {
    alerts: alerts.sort((a, b) => b.risk - a.risk),
    predictions,
  };
}

export function scoreRows(rows: LogRow[]): Alert[] {
  return predictRows(rows).alerts;
}

export function buildDashboard(): DashboardResponse {
  const counts = new Map<AttackType, number>();
  MOCK_ALERTS.forEach((a) => counts.set(a.attack_type, (counts.get(a.attack_type) ?? 0) + 1));
  const attackTypes = Array.from(counts.entries()).map(([type, count]) => ({ type, count }));
  const criticalUsers = new Set(
    MOCK_ALERTS.filter((a) => a.severity === "critical" || a.severity === "high").map((a) => a.entity_id),
  ).size;
  const byUser = new Map<string, Alert>();
  MOCK_ALERTS.forEach((a) => {
    const prev = byUser.get(a.entity_id);
    if (!prev || a.risk > prev.risk) byUser.set(a.entity_id, a);
  });
  const topRiskyUsers = Array.from(byUser.values())
    .sort((a, b) => b.risk - a.risk)
    .slice(0, 6)
    .map((a) => ({ entity_id: a.entity_id, risk: a.risk, attack_type: a.attack_type }));

  return {
    totalLogs: MOCK_LOGS.length,
    alertCount: MOCK_ALERTS.length,
    criticalUsers,
    attackTypes,
    recentAlerts: MOCK_ALERTS.slice(0, 8),
    topRiskyUsers,
  };
}

export function buildUserProfile(entity_id: string): UserProfile {
  const history = MOCK_LOGS.filter((l) => l.entity_id === entity_id).slice(0, 40);
  const sample = history[0];
  return {
    entity_id,
    normal_login_time: "09:00 - 11:00 IST",
    normal_device: sample?.device_fingerprint ?? "Windows-Chrome",
    normal_location: sample?.geo_location ?? "Pune, IN",
    total_sessions: history.length,
    avg_session_duration: history.length
      ? Math.round(history.reduce((s, r) => s + r.session_duration, 0) / history.length)
      : 0,
    history,
    behavior_sequence: ["login", "hr", "payroll", "logout"],
  };
}
