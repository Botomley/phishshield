# 🛡️ PhishShield — Phishing URL Detection System

A professional, end-to-end phishing URL detection platform with:

- **FastAPI backend** — ML-powered REST API with batch scanning
- **Streamlit dashboard** — Real-time web UI with scan history and charts
- **Chrome Extension** — One-click URL scanning directly in the browser
- **ML Training Pipeline** — Train your own model on any labelled dataset

---

## 🏗️ Architecture

```
phishshield/
├── api/                        # FastAPI backend
│   ├── app.py                  # Main app with CORS & middleware
│   ├── routers/
│   │   ├── predict.py          # POST /api/v1/predict  (single + batch)
│   │   └── health.py           # GET  /api/v1/health
│   ├── core/
│   │   ├── feature_extraction.py   # 30+ URL features (offline, fast)
│   │   ├── model.py                # Model loader with demo fallback
│   │   └── saved_models/           # phishing_model.pkl lives here
│   ├── requirements.txt
│   └── Dockerfile
│
├── dashboard/                  # Streamlit web UI
│   ├── app.py
│   ├── components/
│   │   ├── header.py
│   │   ├── results.py          # Gauge chart + feature table
│   │   └── history.py          # Session scan history
│   ├── requirements.txt
│   └── Dockerfile
│
├── extension/                  # Chrome Extension (MV3)
│   ├── manifest.json
│   ├── popup/
│   │   ├── popup.html
│   │   ├── popup.css
│   │   └── popup.js
│   ├── background/
│   │   └── background.js       # Service worker, auto-scan, notifications
│   └── assets/                 # Place icon16/48/128.png here
│
├── ml_pipeline/
│   ├── train.py                # Full training pipeline (RF, GB, LR, XGBoost)
│   └── requirements.txt
│
└── docker-compose.yml
```

---

## 🚀 Quick Start

### 1. Run with Docker (recommended)

```bash
docker compose up --build
```

- API:       http://localhost:8000
- API Docs:  http://localhost:8000/docs
- Dashboard: http://localhost:8501

> **Note:** The API auto-trains a demo model on first start if no saved model is found.

### 2. Run locally (development)

**API:**
```bash
cd api
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
```

**Dashboard:**
```bash
cd dashboard
pip install -r requirements.txt
API_URL=http://localhost:8000/api/v1/predict streamlit run app.py
```

---

## 🔌 Chrome Extension

1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** → select the `extension/` folder
4. Make sure the API is running on `localhost:8000`
5. Click the 🛡️ PhishShield icon on any page

**Features:**
- Instant scan of current tab URL
- Visual risk gauge with indicators
- Right-click any link → Scan with PhishShield
- Optional auto-scan on page load (toggle in popup)
- Desktop notifications for phishing detections

---

## 🤖 Train Your Own Model

```bash
cd ml_pipeline
pip install -r requirements.txt

python train.py --data /path/to/phish.csv --output ../api/core/saved_models
```

**Expected CSV format:**

| Column | Description |
|--------|-------------|
| `url`  | Raw URL string |
| `label`| `0` = safe, `1` = phishing (or `legitimate`/`phishing`) |

Additional pre-extracted numeric columns (like in the Kaggle PhiUSIIL dataset) are used automatically.

**Output:**
- `phishing_model.pkl` — trained scikit-learn pipeline
- `model_meta.pkl`    — metadata (feature names, AUC, etc.)
- `confusion_matrix.png`
- `roc_curve.png`
- `feature_importance.png`

---

## 📡 API Reference

### `POST /api/v1/predict`

```json
{
  "url": "https://suspicious-bank-login.xyz/verify"
}
```

**Response:**
```json
{
  "url": "https://suspicious-bank-login.xyz/verify",
  "is_phishing": true,
  "probability": 0.9134,
  "confidence": "Very High",
  "risk_level": "CRITICAL",
  "features": { "url_length": 44, "uses_https": 1, ... },
  "feature_count": 30
}
```

### `POST /api/v1/batch-predict`

Pass a JSON array of up to 50 URLs. Returns a `results` array with per-URL predictions.

### `GET /api/v1/health`

Returns API status, uptime, and Python version.

---

## 🔧 Environment Variables

| Variable  | Default                             | Description          |
|-----------|-------------------------------------|----------------------|
| `API_URL` | `http://api:8000/api/v1/predict`    | Dashboard → API URL  |

---

## 📦 Feature Extraction (30+ features)

The API extracts features **offline** (no DNS/WHOIS calls) for speed:

| Category    | Features |
|-------------|----------|
| Length      | URL length, domain length, path length, query length |
| Counts      | Dots, hyphens, slashes, @-signs, digits, subdomains |
| Ratios      | Digit ratio, letter ratio, special char ratio |
| Entropy     | URL entropy, domain entropy |
| Structural  | Has IP, uses HTTPS, has port, double slash, hex encoding |
| Keywords    | Suspicious keyword count, login/brand keyword flags |
| TLD         | TLD length, suspicious TLD flag |

---

## 🗂️ Datasets

Good public datasets to train on:
- [PhiUSIIL Phishing URL Dataset](https://www.kaggle.com/datasets/hemanthnaidubaglari/phishing-url-detection) (Kaggle)
- [Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset)

---

## 📄 License

MIT
