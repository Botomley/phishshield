from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
import time
from routers import predict, health

app = FastAPI(
    title="PhishShield API",
    description="Real-time phishing URL detection powered by machine learning",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    response.headers["X-Process-Time"] = str(round((time.time() - start) * 1000, 2))
    return response

app.include_router(predict.router, prefix="/api/v1", tags=["Prediction"])
app.include_router(health.router, prefix="/api/v1", tags=["Health"])

@app.get("/")
def root():
    return {
        "service": "PhishShield API",
        "version": "2.0.0",
        "status": "operational",
        "docs": "/docs"
    }

# Pre-load model at startup so first request is instant
@app.on_event("startup")
async def startup_event():
    from core.model import get_model
    print("[PhishShield] Pre-loading model...")
    get_model()
    print("[PhishShield] Model ready.")
