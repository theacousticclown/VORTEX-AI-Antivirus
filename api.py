from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from vortex.scanner import analyze_bytes
from vortex.storage import initialize_db, save_scan, get_history
import base64

app = FastAPI(title="VORTEX Security API", version="1.0.0")
initialize_db()

class AnalyzeRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1)

@app.get("/health")
def health():
    return {"status": "ok", "service": "vortex"}

@app.get("/history")
def history():
    return {"items": get_history()}

@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    try:
        data = base64.b64decode(request.content_base64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 content.") from exc
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds the 20 MiB API limit.")
    result = analyze_bytes(data, request.filename)
    save_scan(result)
    return result
