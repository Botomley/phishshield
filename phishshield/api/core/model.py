"""
Model loader.
- If api/core/saved_models/phishing_model.pkl exists → loads it.
- Otherwise trains a demo model using the actual feature extractor
  so feature counts always match perfectly.

To use your own trained model, run:
    python ml_pipeline/train.py --data /path/to/phish.csv
"""
import joblib
import numpy as np
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "saved_models" / "phishing_model.pkl"
META_PATH  = Path(__file__).parent / "saved_models" / "model_meta.pkl"


def _train_demo_model():
    """
    Build a demo RandomForest trained on hand-crafted safe/phishing URL examples.
    Produces a model whose feature count matches the live extractor exactly.
    """
    from sklearn.ensemble import RandomForestClassifier
    from core.feature_extraction import extract_url_features
    import pandas as pd

    SAFE_URLS = [
        "https://google.com", "https://github.com",
        "https://amazon.com", "https://wikipedia.org",
        "https://stackoverflow.com", "https://github.com/openai/gpt-4",
        "https://docs.python.org/3/", "https://www.bbc.com/news",
        "https://twitter.com/home", "https://linkedin.com/in/somebody",
    ]
    PHISH_URLS = [
        "http://paypal-secure.tk/login",
        "http://192.168.1.1/admin",
        "http://amazon-verify.xyz/account?confirm=1",
        "http://signin.microsoft-support.club/reset",
        "http://bit.ly/3xAbCdE",
        "http://secure-update.tk/verify",
        "http://login.ebay-support.xyz/",
        "http://apple-id-confirm.ga/signin",
    ]

    rng = np.random.default_rng(99)
    rows, labels = [], []

    for url in SAFE_URLS:
        base = extract_url_features(url)
        for _ in range(150):
            noise = {k: max(0, v + rng.normal(0, 0.015)) for k, v in base.items()}
            rows.append(noise)
            labels.append(0)

    for url in PHISH_URLS:
        base = extract_url_features(url)
        for _ in range(150):
            noise = {k: max(0, v + rng.normal(0, 0.02)) for k, v in base.items()}
            rows.append(noise)
            labels.append(1)

    X = pd.DataFrame(rows).fillna(0).values
    y = np.array(labels)

    model = RandomForestClassifier(
        n_estimators=150, random_state=42, class_weight="balanced"
    )
    model.fit(X, y)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump({"n_features": X.shape[1], "demo": True}, META_PATH)
    print(f"[PhishShield] Demo model trained ({X.shape[1]} features). "
          f"Run ml_pipeline/train.py for a production model.")
    return model


def load_model():
    if MODEL_PATH.exists():
        return joblib.load(MODEL_PATH)
    print("[PhishShield] No saved model found — training demo model...")
    return _train_demo_model()


_model = None


def get_model():
    global _model
    if _model is None:
        _model = load_model()
    return _model
