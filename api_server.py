from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sys
import os

# Ensure local imports work
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from pipeline.shield import process_request, enforce_mode as global_enforce_mode
from scanner import core as scanner_core
from layers import layer5_audit

app = FastAPI(title="AgentShield SOC API", version="1.0.0")

# Allow Stitch React Frontend to communicate
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class PromptRequest(BaseModel):
    prompt: str
    user_id: str = "react_user"
    enforce_mode: bool = True

class ScannerRequest(BaseModel):
    target_url: str

@app.post("/api/v1/scan")
def run_scanner(req: ScannerRequest):
    try:
        results = scanner_core.scan_agent(req.target_url)
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/process")
def process_agent_request(req: PromptRequest):
    # Route through the 14-layer shield
    result = process_request(req.prompt, req.user_id, req.enforce_mode)
    return {
        "status": "success",
        "final_response": result["response"],
        "threat_score": result["trace"]["score"],
        "blocked": result["trace"]["blocked"],
        "quarantined": result["trace"]["quarantine_triggered"],
        "trace_logs": result["trace"]["logs"]
    }

@app.get("/api/v1/audit")
def get_audit_logs(limit: int = 20):
    logs = layer5_audit.get_recent_logs(limit)
    return {"logs": logs}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
