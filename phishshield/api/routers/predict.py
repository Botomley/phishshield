from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, HttpUrl, validator
from typing import Dict, Optional
import numpy as np
from core.feature_extraction import extract_url_features
from core.model import get_model

router = APIRouter()


class URLRequest(BaseModel):
    url: str

    @validator("url")
    def validate_url(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("URL cannot be empty")
        if len(v) > 2048:
            raise ValueError("URL too long (max 2048 chars)")
        return v


class PredictionResponse(BaseModel):
    url: str
    is_phishing: bool
    probability: float
    confidence: str
    risk_level: str
    features: Dict[str, float]
    feature_count: int


def _risk_label(prob: float) -> str:
    if prob < 0.3:
        return "LOW"
    elif prob < 0.6:
        return "MEDIUM"
    elif prob < 0.8:
        return "HIGH"
    return "CRITICAL"


def _confidence_label(prob: float) -> str:
    p = abs(prob - 0.5) * 2  # distance from decision boundary
    if p > 0.8:
        return "Very High"
    elif p > 0.5:
        return "High"
    elif p > 0.3:
        return "Medium"
    return "Low"


@router.post("/predict", response_model=PredictionResponse)
async def predict_phishing(request: URLRequest):
    try:
        features = extract_url_features(request.url)
        model = get_model()

        X = np.array(list(features.values())).reshape(1, -1)

        # Handle models that may have been trained on different feature counts
        try:
            prediction = int(model.predict(X)[0])
            proba = float(model.predict_proba(X)[0][1])
        except Exception:
            # Fallback: heuristic-only scoring
            suspicious_score = (
                features.get("suspicious_keyword_count", 0) * 0.1 +
                features.get("has_ip_address", 0) * 0.3 +
                features.get("is_url_shortener", 0) * 0.2 +
                features.get("is_suspicious_tld", 0) * 0.15 +
                (1 - features.get("uses_https", 1)) * 0.1 +
                min(features.get("num_dots", 0) / 10, 0.15)
            )
            proba = min(suspicious_score, 0.99)
            prediction = int(proba >= 0.5)

        return PredictionResponse(
            url=request.url,
            is_phishing=bool(prediction),
            probability=round(proba, 4),
            confidence=_confidence_label(proba),
            risk_level=_risk_label(proba),
            features={k: round(float(v), 4) for k, v in features.items()},
            feature_count=len(features)
        )

    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Prediction failed: {str(e)}")


@router.post("/batch-predict")
async def batch_predict(urls: list[str]):
    if len(urls) > 50:
        raise HTTPException(status_code=400, detail="Max 50 URLs per batch")
    results = []
    for url in urls:
        try:
            req = URLRequest(url=url)
            result = await predict_phishing(req)
            results.append(result.dict())
        except Exception as e:
            results.append({"url": url, "error": str(e)})
    return {"results": results, "total": len(results)}
