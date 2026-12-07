
import sqlite3
import hashlib
import json

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "memory.db"

GENESIS_HASH = "0" * 64


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def generate_hash(data):
    encoded = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def calculate_event_hash(event, previous_hash):
    data = {
        "id": event["id"],
        "memory_id": event["memory_id"],
        "action": event["action"],
        "details": event["details"],
        "created_at": event["created_at"],
        "previous_hash": previous_hash
    }

    return generate_hash(data)


def initialize_integrity():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("PRAGMA table_info(audit_log)")
    columns = [column["name"] for column in cursor.fetchall()]

    if "previous_hash" not in columns:
        cursor.execute(
            "ALTER TABLE audit_log ADD COLUMN previous_hash TEXT"
        )

    if "event_hash" not in columns:
        cursor.execute(
            "ALTER TABLE audit_log ADD COLUMN event_hash TEXT"
        )

    cursor.execute("SELECT * FROM audit_log ORDER BY id ASC")
    events = cursor.fetchall()

    # Initialize an entirely unhashed legacy audit history.
    if events and all(event["event_hash"] is None for event in events):
        previous_hash = GENESIS_HASH

        for event in events:
            event_data = dict(event)
            current_hash = calculate_event_hash(
                event_data,
                previous_hash
            )

            cursor.execute("""
                UPDATE audit_log
                SET previous_hash = ?, event_hash = ?
                WHERE id = ?
            """, (
                previous_hash,
                current_hash,
                event["id"]
            ))

            previous_hash = current_hash

    connection.commit()
    connection.close()


def verify_integrity():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM audit_log ORDER BY id ASC")
    events = cursor.fetchall()

    previous_hash = GENESIS_HASH

    for event in events:
        event = dict(event)

        if event["previous_hash"] != previous_hash:
            connection.close()
            return {
                "valid": False,
                "message": (
                    f"Previous hash mismatch at event {event['id']}"
                )
            }

        expected_hash = calculate_event_hash(
            event,
            previous_hash
        )

        if event["event_hash"] != expected_hash:
            connection.close()
            return {
                "valid": False,
                "message": (
                    f"Event tampering detected at event {event['id']}"
                )
            }

        previous_hash = event["event_hash"]

    connection.close()

    return {
        "valid": True,
        "message": "All audit events passed integrity verification."
    }


def append_audit_event(memory_id, action, details):
    # Verify the existing chain before adding another event.
    result = verify_integrity()

    if not result["valid"]:
        raise ValueError(result["message"])

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT event_hash FROM audit_log
        ORDER BY id DESC LIMIT 1
    """)

    previous_event = cursor.fetchone()

    if previous_event is None:
        previous_hash = GENESIS_HASH
    else:
        previous_hash = previous_event["event_hash"]

        if not previous_hash:
            connection.close()
            raise ValueError("Audit chain has not been initialized.")

    timestamp = datetime.now(timezone.utc).isoformat()

    cursor.execute("""
        INSERT INTO audit_log
        (memory_id, action, details, created_at, previous_hash)
        VALUES (?, ?, ?, ?, ?)
    """, (
        memory_id,
        action,
        details,
        timestamp,
        previous_hash
    ))

    event_id = cursor.lastrowid

    event = {
        "id": event_id,
        "memory_id": memory_id,
        "action": action,
        "details": details,
        "created_at": timestamp
    }

    event_hash = calculate_event_hash(event, previous_hash)

    cursor.execute("""
        UPDATE audit_log
        SET event_hash = ?
        WHERE id = ?
    """, (event_hash, event_id))

    connection.commit()
    connection.close()

    return event_hash
