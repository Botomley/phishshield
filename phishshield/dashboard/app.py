import os
import time
import streamlit as st
import requests
import pandas as pd
from datetime import datetime
from components.header import show_header
from components.results import show_results
from components.history import show_history
from components.stats import show_stats

st.set_page_config(
    page_title="PhishShield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;600&display=swap');
html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
h1, h2, h3 { font-family: 'Space Mono', monospace; }
[data-testid="stAppViewContainer"] { background: #0a0e1a; color: #e2e8f0; }
[data-testid="stSidebar"] { background: #0d1117; border-right: 1px solid #1e2433; }
.stTextInput > div > div > input {
    background: #141927; border: 1px solid #2d3748;
    color: #e2e8f0; border-radius: 8px;
    font-family: 'Space Mono', monospace; font-size: 0.9rem;
}
.stButton > button {
    background: linear-gradient(135deg, #667eea, #764ba2);
    color: white; border: none; border-radius: 8px;
    font-family: 'Space Mono', monospace; font-weight: 700;
    letter-spacing: 0.05em; padding: 0.5rem 2rem; transition: all 0.2s;
}
.stButton > button:hover { transform: translateY(-2px); box-shadow: 0 8px 25px rgba(102,126,234,0.4); }
</style>
""", unsafe_allow_html=True)

# ── Config ────────────────────────────────────────────────────────────────────
DEFAULT_API_URL = os.environ.get("API_URL", "http://api:8000/api/v1/predict")

# ── Session state ─────────────────────────────────────────────────────────────
if "history" not in st.session_state:
    st.session_state.history = []
if "stats" not in st.session_state:
    st.session_state.stats = {"total": 0, "phishing": 0, "safe": 0}

# ── API health check helper ───────────────────────────────────────────────────
def check_api_health(api_url: str) -> bool:
    try:
        health_url = api_url.replace("/api/v1/predict", "/api/v1/health")
        r = requests.get(health_url, timeout=5)
        return r.status_code == 200
    except Exception:
        return False

def call_api(url: str, api_url: str, retries: int = 3) -> dict:
    """Call predict API with retries."""
    last_err = None
    for attempt in range(retries):
        try:
            resp = requests.post(
                api_url,
                json={"url": url},
                timeout=30
            )
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.Timeout:
            last_err = "Request timed out — API may still be warming up. Retrying..."
            time.sleep(2)
        except requests.exceptions.ConnectionError:
            last_err = "Cannot connect to API. Is it running?"
            time.sleep(2)
        except Exception as e:
            last_err = str(e)
            break
    raise Exception(last_err)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## ⚙️ Settings")
    api_url_input = st.text_input("API URL", value=DEFAULT_API_URL)

    # Live API status indicator
    if check_api_health(api_url_input):
        st.success("🟢 API Online")
    else:
        st.error("🔴 API Offline")
        st.info("Make sure the API container is running:\n```\ndocker compose up\n```")

    st.markdown("---")
    st.markdown("### 📊 Session Stats")
    s = st.session_state.stats
    st.metric("Total Scans", s["total"])
    col1, col2 = st.columns(2)
    col1.metric("🟢 Safe", s["safe"])
    col2.metric("🔴 Threats", s["phishing"])
    st.markdown("---")
    st.markdown("### 🔗 Quick Links")
    st.markdown("[API Docs](http://localhost:8000/docs)")
    st.markdown("[Health Check](http://localhost:8000/api/v1/health)")

# ── Main content ──────────────────────────────────────────────────────────────
show_header()
show_stats()

st.markdown("### 🔍 Scan a URL")
col_input, col_btn = st.columns([4, 1])
with col_input:
    url = st.text_input("", placeholder="https://example.com", label_visibility="collapsed")
with col_btn:
    scan_btn = st.button("SCAN", use_container_width=True)

with st.expander("📋 Batch Scan (paste multiple URLs, one per line)"):
    batch_text = st.text_area("URLs", height=120, label_visibility="collapsed",
                               placeholder="https://site1.com\nhttps://site2.com")
    batch_btn = st.button("Scan All", key="batch")

# ── Single scan ───────────────────────────────────────────────────────────────
if scan_btn and url:
    with st.spinner("Analyzing URL..."):
        try:
            result = call_api(url, api_url_input)

            entry = {
                "timestamp": datetime.now(),
                "url": result["url"],
                "status": "⚠️ Phishing" if result["is_phishing"] else "✅ Safe",
                "risk": result["risk_level"],
                "probability": result["probability"],
                "confidence": result["confidence"],
            }
            st.session_state.history.insert(0, entry)
            st.session_state.stats["total"] += 1
            if result["is_phishing"]:
                st.session_state.stats["phishing"] += 1
            else:
                st.session_state.stats["safe"] += 1

            show_results(result)

        except Exception as e:
            st.error(f"❌ {str(e)}")
            st.info("💡 Try these fixes:\n- Wait 10 seconds and scan again (API may be warming up)\n- Check the API URL in the sidebar\n- Open http://localhost:8000/api/v1/health to verify the API is running")

# ── Batch scan ────────────────────────────────────────────────────────────────
if batch_btn and batch_text.strip():
    urls = [u.strip() for u in batch_text.strip().splitlines() if u.strip()]
    if urls:
        with st.spinner(f"Scanning {len(urls)} URLs..."):
            try:
                batch_url = api_url_input.replace("/predict", "/batch-predict")
                resp = requests.post(batch_url, json=urls, timeout=60)
                resp.raise_for_status()
                data = resp.json()
                rows = []
                for r in data.get("results", []):
                    if "error" not in r:
                        rows.append({
                            "URL": r["url"],
                            "Status": "⚠️ Phishing" if r["is_phishing"] else "✅ Safe",
                            "Risk": r["risk_level"],
                            "Probability": f"{r['probability']*100:.1f}%",
                            "Confidence": r["confidence"]
                        })
                if rows:
                    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            except Exception as e:
                st.error(f"Batch scan failed: {e}")

# ── History ───────────────────────────────────────────────────────────────────
show_history()
