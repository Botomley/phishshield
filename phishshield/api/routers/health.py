from fastapi import APIRouter
from datetime import datetime
import platform, sys

router = APIRouter()

START_TIME = datetime.utcnow()

@router.get("/health")
def health_check():
    uptime = (datetime.utcnow() - START_TIME).total_seconds()
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "uptime_seconds": round(uptime, 1),
        "python_version": sys.version.split()[0],
        "platform": platform.system()
    }

@router.get("/version")
def version():
    return {"version": "2.0.0", "model": "RandomForest + Lexical Features"}
