import streamlit as st

def show_header():
    st.markdown("""
    <div style="background:linear-gradient(135deg,#141927,#1a2035);border:1px solid #2d3748;border-radius:16px;padding:2rem 2.5rem;margin-bottom:2rem;">
        <h1 style="font-family:Space Mono,monospace;font-size:2.4rem;color:#e2e8f0;margin:0;">🛡️ PhishShield</h1>
        <p style="color:#718096;margin:0.4rem 0 0 0;">Real-time phishing detection · ML-powered · v2.0</p>
    </div>
    """, unsafe_allow_html=True)
