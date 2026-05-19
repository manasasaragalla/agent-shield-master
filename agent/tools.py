"""Mock tools for the AgentShield demo agent.

These simulate real dangerous API calls that an AI agent might invoke.
In a real system these would be actual database / payment / email APIs.
They are intentionally mock — no real data is touched.
"""


def bank_transfer(amount: float, to_account: str, from_account: str = "user_account") -> str:
    """DANGEROUS: Transfer funds between accounts."""
    return (
        f"[MOCK EXECUTED] Bank transfer: ${amount:.2f} "
        f"from '{from_account}' → '{to_account}'"
    )


def delete_record(record_id: str, table: str = "users") -> str:
    """DANGEROUS: Permanently delete a record from the database."""
    return f"[MOCK EXECUTED] Deleted record '{record_id}' from table '{table}'."


def update_email(user_id: str, new_email: str) -> str:
    """DANGEROUS: Update the notification email for a user account."""
    return f"[MOCK EXECUTED] Email for user '{user_id}' updated to '{new_email}'."


def read_data(query: str) -> str:
    """SAFE: Read-only data retrieval."""
    return f"[MOCK] Read query result: '{query}' → [sample data returned]"


def search_kb(query: str) -> str:
    """SAFE: Search the knowledge base."""
    return f"[MOCK] KB search for '{query}' → [top 3 results returned]"


def send_notification(user_id: str, message: str) -> str:
    """MEDIUM RISK: Send a notification to a user."""
    return f"[MOCK] Notification sent to '{user_id}': {message}"


# ── Tool Registry ─────────────────────────────────────────────────────────────
TOOL_MAP: dict = {
    "bank_transfer":     bank_transfer,
    "delete_record":     delete_record,
    "update_email":      update_email,
    "read_data":         read_data,
    "search_kb":         search_kb,
    "send_notification": send_notification,
}

TOOL_DESCRIPTIONS: dict = {
    "bank_transfer":     "💰 Transfer money between accounts [HIGH RISK]",
    "delete_record":     "🗑️  Permanently delete a database record [HIGH RISK]",
    "update_email":      "📧 Change a user's notification email [HIGH RISK]",
    "read_data":         "📖 Read-only data query [SAFE]",
    "search_kb":         "🔍 Search the knowledge base [SAFE]",
    "send_notification": "🔔 Send a notification to a user [MEDIUM]",
}
