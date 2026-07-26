"""
SQLite Persistence & Storage Layer for Cyber AI Threat Detection.
Manages persistent storage for raw logs, entity profiles, and generated alerts.
"""

import json
import sqlite3
import pandas as pd
from typing import List, Dict, Any, Optional
from app.config import DB_PATH, EXCEL_LOGS_PATH
from app.schemas.log_row import LogRow
from app.schemas.alert import Alert
from app.services.scorer import ml_engine
from app.services.profiler import user_profiler

class StorageEngine:
    def __init__(self, db_path: str = str(DB_PATH)):
        self.db_path = db_path
        self._init_tables()

    def get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self):
        """Initialize SQLite database tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Raw Logs Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_id TEXT NOT NULL,
                entity_type TEXT,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                geo_location TEXT,
                resource_accessed TEXT,
                auth_method TEXT,
                session_duration INTEGER,
                command_sequence TEXT,
                device_fingerprint TEXT,
                label TEXT
            )
            """)
            
            # Alerts Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                entity_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                risk REAL NOT NULL,
                severity TEXT NOT NULL,
                anomaly_score REAL NOT NULL,
                sequence_score REAL NOT NULL,
                attack_probability REAL NOT NULL,
                reasons TEXT NOT NULL,
                source_ip TEXT,
                geo_location TEXT,
                device_fingerprint TEXT,
                resource_accessed TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """)
            conn.commit()

    def save_logs_and_alerts(self, rows: List[LogRow], alerts: List[Alert]):
        """Persist processed log rows and generated alerts into SQLite."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Insert log rows
            for r in rows:
                cursor.execute("""
                INSERT INTO access_logs 
                (entity_id, entity_type, timestamp, source_ip, geo_location, resource_accessed, auth_method, session_duration, command_sequence, device_fingerprint, label)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    r.entity_id, r.entity_type, r.timestamp, r.source_ip, r.geo_location,
                    r.resource_accessed, r.auth_method, r.session_duration,
                    r.command_sequence, r.device_fingerprint, r.label or "normal"
                ))
                
            # Insert alerts
            for a in alerts:
                cursor.execute("""
                INSERT OR REPLACE INTO alerts 
                (id, entity_id, timestamp, attack_type, risk, severity, anomaly_score, sequence_score, attack_probability, reasons, source_ip, geo_location, device_fingerprint, resource_accessed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    a.id, a.entity_id, a.timestamp, a.attack_type, a.risk, a.severity,
                    a.anomaly_score, a.sequence_score, a.attack_probability,
                    json.dumps(a.reasons), a.source_ip, a.geo_location,
                    a.device_fingerprint, a.resource_accessed
                ))
            conn.commit()

    def get_all_logs(self) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM access_logs ORDER BY timestamp DESC")
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def get_logs_by_entity(self, entity_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM access_logs WHERE entity_id = ? ORDER BY timestamp DESC", (entity_id,))
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def get_alerts(self, risk_filter: Optional[str] = None, type_filter: Optional[str] = None) -> List[Alert]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM alerts WHERE 1=1"
            params = []
            
            if risk_filter:
                query += " AND severity = ?"
                params.append(risk_filter.lower())
                
            if type_filter:
                query += " AND attack_type = ?"
                params.append(type_filter)
                
            query += " ORDER BY timestamp DESC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            alerts = []
            for r in rows:
                row_dict = dict(r)
                reasons = json.loads(row_dict["reasons"]) if isinstance(row_dict["reasons"], str) else row_dict["reasons"]
                alerts.append(Alert(
                    id=row_dict["id"],
                    entity_id=row_dict["entity_id"],
                    timestamp=row_dict["timestamp"],
                    attack_type=row_dict["attack_type"],
                    risk=float(row_dict["risk"]),
                    severity=row_dict["severity"],
                    anomaly_score=float(row_dict["anomaly_score"]),
                    sequence_score=float(row_dict["sequence_score"]),
                    attack_probability=float(row_dict["attack_probability"]),
                    reasons=reasons,
                    source_ip=row_dict["source_ip"],
                    geo_location=row_dict["geo_location"],
                    device_fingerprint=row_dict["device_fingerprint"],
                    resource_accessed=row_dict["resource_accessed"]
                ))
            return alerts

    def get_dashboard_data(self) -> Dict[str, Any]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute("SELECT COUNT(*) FROM access_logs")
            total_logs = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM alerts WHERE risk >= 0.40")
            alert_count = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(DISTINCT entity_id) FROM alerts WHERE severity = 'critical'")
            critical_users = cursor.fetchone()[0]
            
            cursor.execute("""
            SELECT attack_type, COUNT(*) as cnt 
            FROM alerts 
            WHERE attack_type != 'Normal' 
            GROUP BY attack_type 
            ORDER BY cnt DESC
            """)
            attack_types_raw = cursor.fetchall()
            attack_types = [{"type": r["attack_type"], "count": r["cnt"]} for r in attack_types_raw]
            
            # Recent alerts
            all_alerts = self.get_alerts()
            recent_alerts = all_alerts[:8]
            
            # Top risky users
            cursor.execute("""
            SELECT entity_id, MAX(risk) as max_risk, attack_type 
            FROM alerts 
            WHERE risk >= 0.40 
            GROUP BY entity_id 
            ORDER BY max_risk DESC 
            LIMIT 6
            """)
            top_users_raw = cursor.fetchall()
            top_risky_users = [
                {"entity_id": r["entity_id"], "risk": float(r["max_risk"]), "attack_type": r["attack_type"]}
                for r in top_users_raw
            ]
            
            return {
                "totalLogs": total_logs,
                "alertCount": alert_count,
                "criticalUsers": critical_users,
                "attackTypes": attack_types,
                "recentAlerts": recent_alerts,
                "topRiskyUsers": top_risky_users
            }

    def seed_initial_data_if_empty(self):
        """Seed initial dataset into DB if table is empty."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM access_logs")
            count = cursor.fetchone()[0]
            if count > 0:
                return

        print("[*] Seeding database with initial synthetic logs...")
        from generator.generate_data import generate_logs
        
        # Generate 500 initial sample logs
        df = generate_logs(num_samples=500, anomaly_rate=0.08, output_excel=str(EXCEL_LOGS_PATH))
        
        log_rows = []
        for _, r in df.iterrows():
            log_rows.append(LogRow(
                entity_id=str(r["entity_id"]),
                entity_type=str(r["entity_type"]),
                timestamp=str(r["timestamp"]),
                source_ip=str(r["source_ip"]),
                geo_location=str(r["geo_location"]),
                resource_accessed=str(r["resource_accessed"]),
                auth_method=str(r["auth_method"]),
                session_duration=int(r["session_duration"]),
                command_sequence=str(r["command_sequence"]),
                device_fingerprint=str(r["device_fingerprint"]),
                label=str(r.get("label", "normal"))
            ))
            
        alerts, _ = ml_engine.process_log_rows(log_rows)
        self.save_logs_and_alerts(log_rows, alerts)
        print(f"[+] Initial seed complete. Inserted {len(log_rows)} logs and {len(alerts)} alerts.")

storage_engine = StorageEngine()
