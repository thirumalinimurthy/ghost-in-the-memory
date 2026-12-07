
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "memory.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            memory_key TEXT NOT NULL,
            content TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            memory_id INTEGER,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def record_event(memory_id, action, details):
    from src.integrity import append_audit_event
    return append_audit_event(memory_id, action, details)


def add_memory(memory_key, content, source):
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM memories
        WHERE LOWER(memory_key) = LOWER(?)
        ORDER BY id DESC
    """, (memory_key,))

    existing = cursor.fetchall()

    for memory in existing:
        if memory["content"].strip().casefold() == content.strip().casefold():
            connection.close()
            return {
                "status": "duplicate",
                "message": "This memory already exists."
            }

    conflict = any(
        memory["status"] == "approved"
        and memory["content"].strip().casefold()
        != content.strip().casefold()
        for memory in existing
    )

    status = "review" if conflict else "pending"
    timestamp = datetime.now(timezone.utc).isoformat()

    cursor.execute("""
        INSERT INTO memories
        (memory_key, content, source, status, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (memory_key, content, source, status, timestamp))

    memory_id = cursor.lastrowid

    connection.commit()
    connection.close()

    record_event(
        memory_id,
        "MEMORY_CREATED",
        f"New memory created with status: {status}"
    )

    return {
        "id": memory_id,
        "status": status,
        "message": "Memory stored successfully."
    }


def get_all_memories():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM memories ORDER BY id DESC")

    memories = [dict(row) for row in cursor.fetchall()]
    connection.close()

    return memories


def update_memory_status(memory_id, new_status):
    if new_status not in ("approved", "rejected"):
        return False

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT status FROM memories WHERE id = ?",
        (memory_id,)
    )

    memory = cursor.fetchone()

    if memory is None or memory["status"] not in ("pending", "review"):
        connection.close()
        return False

    cursor.execute(
        "UPDATE memories SET status = ? WHERE id = ?",
        (new_status, memory_id)
    )

    connection.commit()
    connection.close()

    record_event(
        memory_id,
        "MEMORY_" + new_status.upper(),
        f"Memory {memory_id} was {new_status}."
    )

    return True


def get_audit_history():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM audit_log ORDER BY id DESC")

    events = [dict(row) for row in cursor.fetchall()]
    connection.close()

    return events
