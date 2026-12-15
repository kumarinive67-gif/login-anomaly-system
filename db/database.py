import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "login_system.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                usual_location TEXT NOT NULL,
                usual_device TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                login_hour INTEGER NOT NULL,
                failed_attempts INTEGER NOT NULL,
                location TEXT NOT NULL,
                device_type TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_label TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS anomaly_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_id INTEGER NOT NULL,
                user_id TEXT NOT NULL,
                risk_label TEXT NOT NULL,
                reason TEXT NOT NULL,
                alert_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (log_id) REFERENCES login_logs (log_id)
            )
        """)

        cursor.executemany(
            """
            INSERT OR IGNORE INTO users (user_id, username, usual_location, usual_device)
            VALUES (?, ?, ?, ?)
            """,
            [
                ("U101", "Arun", "Chennai", "Laptop"),
                ("U102", "Divya", "Madurai", "Mobile"),
                ("U103", "Karthik", "Coimbatore", "Laptop"),
            ],
        )
        conn.commit()


def insert_login_log(record: dict, risk_label: str, reason: str) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO login_logs (
                user_id, login_hour, failed_attempts, location,
                device_type, status, risk_label, reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["user_id"],
                record["login_hour"],
                record["failed_attempts"],
                record["location"],
                record["device_type"],
                record["status"],
                risk_label,
                reason,
            ),
        )
        log_id = cursor.lastrowid

        if risk_label == "Anomaly":
            cursor.execute(
                """
                INSERT INTO anomaly_alerts (log_id, user_id, risk_label, reason)
                VALUES (?, ?, ?, ?)
                """,
                (log_id, record["user_id"], risk_label, reason),
            )

        conn.commit()
        return log_id


def get_recent_logs(limit: int = 25):
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM login_logs ORDER BY log_id DESC LIMIT ?", (limit,)
        ).fetchall()


def get_summary_stats():
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) AS cnt FROM login_logs").fetchone()["cnt"]
        anomalies = conn.execute(
            "SELECT COUNT(*) AS cnt FROM login_logs WHERE risk_label = 'Anomaly'"
        ).fetchone()["cnt"]
        normal = total - anomalies
        return {
            "total_logins": total,
            "normal_logins": normal,
            "anomaly_alerts": anomalies,
        }