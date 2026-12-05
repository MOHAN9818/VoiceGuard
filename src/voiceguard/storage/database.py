import json
import logging
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = Path("data/voiceguard.db")


class DuplicateCallConflict(Exception):
    """Raised when a call ID is reused with different content."""


class StorageError(Exception):
    """Raised when persistent storage cannot complete an operation."""


def get_database_path() -> Path:
    configured_path = os.getenv("VOICEGUARD_DB_PATH")

    if configured_path:
        return Path(configured_path)

    return DEFAULT_DB_PATH


def get_connection() -> sqlite3.Connection:
    db_path = get_database_path()

    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection
    except (OSError, sqlite3.Error) as error:
        logger.error("Database connection failed: %s", type(error).__name__)
        raise StorageError("Database storage is unavailable.") from error


def initialize_database() -> None:
    try:
        with closing(get_connection()) as connection, connection:
            connection.execute("PRAGMA journal_mode = WAL")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS calls (
                    call_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    transcript_json TEXT NOT NULL,
                    message_count INTEGER NOT NULL,
                    content_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS audit_reports (
                    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_reports_call_id
                ON audit_reports (call_id, report_id DESC)
            """)
    except StorageError:
        raise
    except sqlite3.Error as error:
        logger.error("Database initialization failed: %s", type(error).__name__)
        raise StorageError("Failed to initialize database storage.") from error


def check_database_health() -> bool:
    try:
        with closing(get_connection()) as connection:
            connection.execute("SELECT 1").fetchone()
        return True
    except StorageError:
        return False
    except sqlite3.Error as error:
        logger.error("Database health check failed: %s", type(error).__name__)
        return False


def save_call(transcript_data: dict, content_hash: str) -> dict:
    call_id = transcript_data["call_id"]
    created_at = datetime.now(UTC).isoformat()

    try:
        with closing(get_connection()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")

            existing = connection.execute(
                """
                SELECT call_id, message_count, content_hash, created_at
                FROM calls
                WHERE call_id = ?
                """,
                (call_id,),
            ).fetchone()

            if existing:
                if existing["content_hash"] != content_hash:
                    raise DuplicateCallConflict(
                        "Call ID already exists with different content"
                    )

                return {
                    "call_id": existing["call_id"],
                    "status": "already_exists",
                    "message_count": existing["message_count"],
                    "content_hash": existing["content_hash"],
                    "created_at": existing["created_at"],
                }

            messages = transcript_data["messages"]

            connection.execute(
                """
                INSERT INTO calls (
                    call_id,
                    agent_id,
                    transcript_json,
                    message_count,
                    content_hash,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    call_id,
                    transcript_data["agent_id"],
                    json.dumps(
                        transcript_data,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                    len(messages),
                    content_hash,
                    created_at,
                ),
            )

            return {
                "call_id": call_id,
                "status": "accepted",
                "message_count": len(messages),
                "content_hash": content_hash,
                "created_at": created_at,
            }
    except (DuplicateCallConflict, StorageError):
        raise
    except sqlite3.Error as error:
        logger.error("Failed to persist call: %s", type(error).__name__)
        raise StorageError("Failed to persist call transcript.") from error


def save_audit_report(report_data: dict) -> dict:
    created_at = datetime.now(UTC).isoformat()

    try:
        with closing(get_connection()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                INSERT INTO audit_reports (
                    call_id,
                    report_json,
                    risk_score,
                    risk_level,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report_data["call_id"],
                    json.dumps(
                        report_data,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                    report_data["risk_assessment"]["risk_score"],
                    report_data["risk_assessment"]["risk_level"],
                    created_at,
                ),
            )

            return {
                "report_id": cursor.lastrowid,
                "call_id": report_data["call_id"],
                "created_at": created_at,
            }
    except StorageError:
        raise
    except sqlite3.Error as error:
        logger.error("Failed to save audit report: %s", type(error).__name__)
        raise StorageError("Failed to persist audit report.") from error


def get_audit_report(call_id: str) -> dict | None:
    try:
        with closing(get_connection()) as connection:
            row = connection.execute(
                """
                SELECT report_json
                FROM audit_reports
                WHERE call_id = ?
                ORDER BY report_id DESC
                LIMIT 1
                """,
                (call_id,),
            ).fetchone()
    except StorageError:
        raise
    except sqlite3.Error as error:
        logger.error("Failed to fetch audit report: %s", type(error).__name__)
        raise StorageError("Failed to retrieve audit report.") from error

    if row is None:
        return None

    try:
        return json.loads(row["report_json"])
    except json.JSONDecodeError as error:
        logger.error("Corrupted audit report JSON for call_id=%s", call_id)
        raise StorageError("Stored audit report data is invalid.") from error


def list_audit_reports(limit: int = 20, offset: int = 0) -> list[dict]:
    try:
        with closing(get_connection()) as connection:
            rows = connection.execute(
                """
                SELECT report_json
                FROM audit_reports
                ORDER BY report_id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
    except StorageError:
        raise
    except sqlite3.Error as error:
        logger.error("Failed to list audit reports: %s", type(error).__name__)
        raise StorageError("Failed to retrieve audit report history.") from error

    try:
        return [json.loads(row["report_json"]) for row in rows]
    except json.JSONDecodeError as error:
        logger.error("Corrupted audit report JSON in report history")
        raise StorageError("Stored audit report history is invalid.") from error
