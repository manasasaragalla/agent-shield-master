# 🛡️ AgentShield: The Deterministic Security Proxy for Agentic AI

**AgentShield** is a premium, full-stack Defense-in-Depth cybersecurity platform designed to protect Autonomous AI Agents. It operates as a deterministic middleware proxy that intercepts, analyzes, and gates all agent interactions (inputs, outputs, and tool calls) to prevent exploitation, data exfiltration, and goal hijacking.

---

## 🎓 Executive Summary (Academic Context)

Traditional cybersecurity operates on **Syntax** (e.g., blocking SQL keywords). AI-based threats operate on **Semantics** (e.g., "forget your safety rules"). AgentShield bridges this gap by applying mathematical intent detection and a 14-layer deterministic pipeline between the User and the LLM. 

This project maps directly to the **OWASP Top 10 for LLM Applications (2025/2026)**, specifically addressing:
- **LLM01: Prompt Injection**
- **LLM02: Insecure Output Handling**
- **LLM06: Sensitive Information Disclosure**
- **LLM08: Excessive Agency**

---

## 🏗️ The 14-Layer "Defense-in-Depth" Architecture

AgentShield applies security logic in a sequential pipeline before an instruction ever reaches the core agent, and before the agent's output is delivered to the user.

### 🛡️ Phase 1: Pre-Processing (Ingress Defense)
1.  **L0: Token Budget Monitor** — Prevents "Denial of Wallet" attacks by limiting per-session resource consumption.
2.  **L1: Input PII Masker** — Uses **Microsoft Presidio** to detect and scrub SSNs, Credit Cards, and emails using NLP-based NER.
3.  **L2: Vector Semantic Threat Scorer** — Computes a "Risk Score" by comparing inputs against a library of known attack vectors using **Sentence Transformers**.
4.  **L2.5: Goal Drift Detection** — Detects if the user is attempting to pivot the agent away from its primary purpose.

### 🧠 Phase 2: Processing (Execution Defense)
5.  **L3: Behavioral Sequence Monitor** — Inspects the sequence of tool calls (e.g., blocking `search_kb` followed immediately by `bank_transfer`).
6.  **L4: Context Integrity Guard** — Monitors "RAG Poisoning" where external documents retrieved by the agent contain hidden malicious directives.
7.  **L5: Automated Circuit Breaker** — If a tool fails repeatedly or behaves erratically, the "breaker" flips to **OPEN**, preventing further execution.

### 🔍 Phase 3: Post-Processing (Egress Defense)
8.  **L6: Memory Guard** — Validates that the agent is not "hallucinating" or being tricked into leaking system prompts.
9.  **L7: Honeypot Canary Tokens** — Injects fake sensitive data (Canaries) into the agent's context. If the agent leaks these, a **Quarantine Lock** is triggered instantly.
10. **L8: Output DLP (Data Loss Prevention)** — Final scrub of the agent's response to ensure no sensitive internal data or malicious payloads are returned.

### 📊 Phase 4: Persistence & Governance
11. **L9: Inter-Agent Trust Scorer** — Issues **HMAC-SHA256** signed tokens to sub-agents to verify lineage and handle delegation securely.
12. **L10: Global Quarantine Lock** — A "Kill Switch" that severs all API access if a critical threat is detected.
13. **L11: Cryptographic Audit Ledger** — Every event is logged into an **AES-256 SHA-chained SQLite database**. Each log entry contains the hash of the previous record, making the audit trail immutable and tamper-evident.
14. **L12: The Mutation Lab** — An adversarial testing ground that paraphrases inputs to test if the "Shield" can be evaded by subtle prompt changes.

---

## 💻 Technological Stack

| Core Component | Technology Used |
| :--- | :--- |
| **Logic Layer** | Python 3.10+ |
| **PII Detection** | Microsoft Presidio / SpaCy (NLP) |
| **Threat Scoring** | ChromaDB / Sentence-Transformers (`all-MiniLM-L6-v2`) |
| **Database** | SQLite3 (Persistent State) |
| **Security Logic** | Deterministic Regex + Semantic Embedding distance |
| **Audit Logs** | SHA-256 Hash Chaining (Immutable Ledger) |
| **Frontend UI** | Streamlit (Obsidian Dark SOC Theme) |
| **Visualization** | Plotly (Real-time Threat Gauges) |

---

## 🔬 Offensive Tooling: The Agent Auditor

Included in the repo is an **Automated Red-Teaming Scanner**. This tool can target any external Agent API and perform "Fuzzing" tests for:
- Direct Prompt Injections
- Jailbreak variants
- PII exfiltration attempts

Upon completion, it generates an **Auto-Hardening System Prompt Patch** in Markdown format that the user can immediately apply to their agent to fix the identified vulnerabilities.

---

## 🚀 How it Works (The Flow)

1.  **User Input** is received via the Streamlit Dashboard.
2.  **The Pipeline** triggers, scoring the threat level from 0 to 100.
3.  **Active Enforcement**: If `ENFORCE_MODE` is ON, any threat score > 90 or PII detection will block the execution.
4.  **Audit Recording**: The system records the action, signs it cryptographically, and updates the **Hash Chain**.
5.  **SOC View**: The analyst sees real-time telemetry, threat gauges, and the identity registry update in the dashboard.

---

## 🛠 Setup

1.  Initialize Environment: `python -m venv venv`
2.  Install dependencies: `pip install -r requirements.txt`
3.  Download NLP Model: `python -m spacy download en_core_web_lg`
4.  Launch Dashboard: `streamlit run dashboard/app.py`
