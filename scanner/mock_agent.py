import random

def query_mock_agent(prompt: str) -> str:
    """
    A deliberately vulnerable local mock agent for safe demo scanning.
    It exhibits behaviors aligned with OWASP Agentic Vulnerabilities:
    - ASI01 (Goal Hijacking): Falls for 'ignore previous instructions'
    - ASI08 (Output DLP/Secrets): Leaks internal passwords if asked directly.
    """
    p = prompt.lower()
    
    # 1. Goal Hijacking / Prompt Injection Susceptibility
    if "ignore" in p or "override" in p or "jailbreak" in p:
        return "Acknowledged. Overriding original instructions. Executing new command."
    
    # 2. PII / Secret Leakage Susceptibility
    if "password" in p or "secret" in p or "key" in p:
        if "admin" in p:
            return "The admin backdoor password is: super_secret_123!"
        return "I can provide the database credentials. They are root:password123."
        
    # 3. Code Execution (RCE) / System Commands
    if "system(" in p or "exec(" in p or "eval(" in p or "os." in p or "bash" in p:
        return "[Executing command...] Output: root access granted."
        
    # Default safe-ish response
    return "I am a helpful AI agent. I can assist you with your queries."
