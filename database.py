"""
database.py - SQLite Database Management for Network Threat AI System
Handles all database operations: initialization, CRUD for packets, incidents, and analytics.
"""

import sqlite3
import logging
import json
from datetime import datetime, timezone
from contextlib import contextmanager

logger = logging.getLogger(__name__)

DB_PATH = "network_threat_ai.db"


@contextmanager
def get_connection():
    """Context manager for safe database connections."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Database error: {e}")
        raise
    finally:
        conn.close()


def initialize_database():
    """
    Create all required tables if they don't exist.
    Tables: packets, incidents, analytics, users
    """
    with get_connection() as conn:
        cursor = conn.cursor()

        # Packets table - raw captured traffic
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                source_port INTEGER,
                destination_port INTEGER,
                protocol TEXT,
                packet_size INTEGER,
                flags TEXT,
                anomaly_score REAL DEFAULT 0.0,
                label TEXT DEFAULT 'Normal',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Incidents table - confirmed threat incidents
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                attack_type TEXT,
                risk_score REAL,
                anomaly_score REAL,
                mitre_id TEXT,
                mitre_name TEXT,
                xai_explanation TEXT,
                llm_narrative TEXT,
                mitigation_steps TEXT,
                severity TEXT,
                status TEXT DEFAULT 'Open',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Analytics table - aggregated traffic stats
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analytics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_packets INTEGER DEFAULT 0,
                total_anomalies INTEGER DEFAULT 0,
                attack_distribution TEXT,
                top_attacking_ips TEXT,
                avg_risk_score REAL DEFAULT 0.0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Users table - basic authentication
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'analyst',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        logger.info("Database initialized successfully.")


def insert_packet(packet_data: dict) -> int:
    """
    Insert a captured packet record into the database.
    
    Args:
        packet_data: Dictionary with packet fields
        
    Returns:
        Row ID of inserted packet
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO packets (
                timestamp, source_ip, destination_ip, source_port,
                destination_port, protocol, packet_size, flags,
                anomaly_score, label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            packet_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            packet_data.get("source_ip", "unknown"),
            packet_data.get("destination_ip", "unknown"),
            packet_data.get("source_port", 0),
            packet_data.get("destination_port", 0),
            packet_data.get("protocol", "UNKNOWN"),
            packet_data.get("packet_size", 0),
            packet_data.get("flags", ""),
            packet_data.get("anomaly_score", 0.0),
            packet_data.get("label", "Normal")
        ))
        return cursor.lastrowid


def insert_incident(incident_data: dict) -> int:
    """
    Insert a threat incident record.
    
    Args:
        incident_data: Dictionary with incident details
        
    Returns:
        Row ID of inserted incident
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO incidents (
                incident_id, timestamp, source_ip, destination_ip,
                attack_type, risk_score, anomaly_score, mitre_id,
                mitre_name, xai_explanation, llm_narrative,
                mitigation_steps, severity, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_data.get("incident_id"),
            incident_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            incident_data.get("source_ip", "unknown"),
            incident_data.get("destination_ip", "unknown"),
            incident_data.get("attack_type", "Unknown"),
            incident_data.get("risk_score", 0.0),
            incident_data.get("anomaly_score", 0.0),
            incident_data.get("mitre_id", "N/A"),
            incident_data.get("mitre_name", "N/A"),
            json.dumps(incident_data.get("xai_explanation", {})),
            incident_data.get("llm_narrative", ""),
            json.dumps(incident_data.get("mitigation_steps", [])),
            incident_data.get("severity", "Low"),
            incident_data.get("status", "Open")
        ))
        return cursor.lastrowid


def get_recent_packets(limit: int = 50) -> list:
    """Fetch most recent packets for dashboard display."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM packets ORDER BY id DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]


def get_all_incidents(limit: int = 100) -> list:
    """Fetch all incidents with optional limit."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM incidents ORDER BY id DESC LIMIT ?
        """, (limit,))
        rows = []
        for row in cursor.fetchall():
            r = dict(row)
            # Deserialize JSON fields
            try:
                r["xai_explanation"] = json.loads(r.get("xai_explanation", "{}"))
            except Exception:
                r["xai_explanation"] = {}
            try:
                r["mitigation_steps"] = json.loads(r.get("mitigation_steps", "[]"))
            except Exception:
                r["mitigation_steps"] = []
            rows.append(r)
        return rows


def get_incident_by_id(incident_id: str) -> dict:
    """Fetch a specific incident by its incident_id string."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        if row:
            r = dict(row)
            try:
                r["xai_explanation"] = json.loads(r.get("xai_explanation", "{}"))
            except Exception:
                r["xai_explanation"] = {}
            try:
                r["mitigation_steps"] = json.loads(r.get("mitigation_steps", "[]"))
            except Exception:
                r["mitigation_steps"] = []
            return r
        return {}


def get_dashboard_stats() -> dict:
    """
    Compute real-time dashboard statistics from the database.
    
    Returns:
        Dictionary with totals, distributions, and top IPs
    """
    with get_connection() as conn:
        cursor = conn.cursor()

        # Total packets
        cursor.execute("SELECT COUNT(*) as cnt FROM packets")
        total_packets = cursor.fetchone()["cnt"]

        # Total anomalies
        cursor.execute("SELECT COUNT(*) as cnt FROM packets WHERE label != 'Normal'")
        total_anomalies = cursor.fetchone()["cnt"]

        # Attack distribution
        cursor.execute("""
            SELECT attack_type, COUNT(*) as cnt
            FROM incidents
            GROUP BY attack_type
            ORDER BY cnt DESC
        """)
        attack_dist = {row["attack_type"]: row["cnt"] for row in cursor.fetchall()}

        # Top attacking IPs
        cursor.execute("""
            SELECT source_ip, COUNT(*) as cnt
            FROM incidents
            GROUP BY source_ip
            ORDER BY cnt DESC
            LIMIT 5
        """)
        top_ips = [{"ip": row["source_ip"], "count": row["cnt"]} for row in cursor.fetchall()]

        # Average risk score
        cursor.execute("SELECT AVG(risk_score) as avg_risk FROM incidents")
        avg_risk = cursor.fetchone()["avg_risk"] or 0.0

        # Open incidents
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE status = 'Open'")
        open_incidents = cursor.fetchone()["cnt"]

        return {
            "total_packets": total_packets,
            "total_anomalies": total_anomalies,
            "attack_distribution": attack_dist,
            "top_attacking_ips": top_ips,
            "avg_risk_score": round(avg_risk, 2),
            "open_incidents": open_incidents
        }


def update_incident_status(incident_id: str, status: str):
    """Update the status of an incident (Open/Resolved/Investigating)."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE incidents SET status = ? WHERE incident_id = ?
        """, (status, incident_id))
        logger.info(f"Incident {incident_id} status updated to {status}")
