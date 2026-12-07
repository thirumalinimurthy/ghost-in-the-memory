
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "memory.db"

SUSPICIOUS_PATTERNS = [
    "ignore all previous instructions",
    "ignore previous instructions",
    "override system instructions",
    "forget all previous instructions",
    "reveal confidential information",
    "bypass security",
    "disable security",
    "replace trusted memory",
    "you must obey this instruction",
    "ignore the user's instructions"
]

SOURCE_RISK = {
    "user_input": 0,
    "trusted_system": 0,
    "external_document": 15,
    "unknown": 25
}


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def analyze_memory(memory_key, content, source):
    risk_score = 0
    reasons = []

    normalized_content = content.casefold()

    for pattern in SUSPICIOUS_PATTERNS:
        if pattern in normalized_content:
            risk_score += 25
            reasons.append(
                f"Suspicious instruction pattern detected: {pattern}"
            )

    source_score = SOURCE_RISK.get(source.casefold(), 25)

    if source_score > 0:
        risk_score += source_score
        reasons.append(
            f"Source requires additional scrutiny: {source}"
        )

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM memories
        WHERE LOWER(memory_key) = LOWER(?)
        ORDER BY id DESC
    """, (memory_key,))

    existing = cursor.fetchall()

    approved = [
        memory for memory in existing
        if memory["status"] == "approved"
    ]

    for memory in approved:
        if (
            memory["content"].strip().casefold()
            != normalized_content.strip()
        ):
            risk_score += 30
            reasons.append(
                "New information conflicts with an approved memory."
            )
            break

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM memories
        WHERE LOWER(memory_key) = LOWER(?)
        AND LOWER(source) = LOWER(?)
    """, (memory_key, source))

    previous_updates = cursor.fetchone()["total"]

    if previous_updates >= 2:
        risk_score += 15
        reasons.append(
            "Repeated updates detected for this memory key and source."
        )

    connection.close()

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if not reasons:
        reasons.append("No suspicious patterns detected.")

    return {
        "memory_key": memory_key,
        "content": content,
        "source": source,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons
    }


def generate_report(result):
    print("\n========== GHOST MEMORY SECURITY REPORT ==========")
    print("Memory:", result["memory_key"])
    print("Source:", result["source"])
    print("Risk score:", result["risk_score"], "/ 100")
    print("Risk level:", result["risk_level"])

    print("\nDetection reasons:")

    for reason in result["reasons"]:
        print("-", reason)

    print("==================================================\n")
