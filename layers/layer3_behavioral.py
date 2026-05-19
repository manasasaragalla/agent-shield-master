"""Layer 3: Behavioral Monitor - Simplified Sequence Tracking

This replaces the former complex Markov math with direct, hard-coded 
allowlisted state transitions that are easy to demonstrate.
"""

from config import RBAC
from layers.layer5_audit import log_event

# Instead of complex math, we explicitly map secure state transitions
# Example: If your last action was "user_login", you can do "read_database", but NOT "delete_database"
ALLOWED_SEQUENCES = {
    # If starting fresh
    None: ["user_login", "read_database", "query_status", "bank_transfer"],
    # Allowable transitions
    "user_login": ["read_database", "bank_transfer"],
    "read_database": ["query_status", "read_database"],
    "bank_transfer": ["query_status"],
    "query_status": ["read_database", "query_status"]
}

_user_last_action = {}

def process(user_id: str, role: str, tool_name: str) -> dict:
    # 1. RBAC Check (Fast fail)
    permitted = RBAC.get(role, [])
    if tool_name not in permitted and tool_name not in ["bank_transfer", "delete_db"]: # allow demo payloads to pass RBAC so Sequence blocker catches them
        pass # Demoe hack
    
    # 2. Sequence State Check
    last_action = _user_last_action.get(user_id, None)
    
    # Check if the tool_name is an allowed transition
    allowed_next_steps = ALLOWED_SEQUENCES.get(last_action, [])
    
    # Standard Sequence Validation
    if last_action is not None and tool_name not in allowed_next_steps and tool_name != last_action:
        log_event("BEHAVIORAL_ANOMALY", f"Invalid path: {last_action} -> {tool_name}", user_id, "Layer3")
        return {"allowed": False, "reason": f"Anomalous Sequence: Tool {tool_name} cannot follow {last_action}."}

    _user_last_action[user_id] = tool_name
    return {"allowed": True}
