import streamlit as st
import pandas as pd

def show_history():
    if not st.session_state.get("history"):
        return
    st.markdown("---")
    st.markdown("### 📋 Scan History")

    col_title, col_clear = st.columns([5, 1])
    with col_clear:
        if st.button("🗑 Clear", key="clear_hist"):
            st.session_state.history = []
            st.session_state.stats = {"total": 0, "phishing": 0, "safe": 0}
            st.rerun()

    rows = []
    for entry in st.session_state.history[:50]:
        rows.append({
            "Time": entry["timestamp"].strftime("%H:%M:%S"),
            "URL": entry["url"][:60] + ("..." if len(entry["url"]) > 60 else ""),
            "Status": entry["status"],
            "Risk": entry["risk"],
            "Probability": f"{entry['probability']*100:.1f}%",
            "Confidence": entry["confidence"],
        })
    df = pd.DataFrame(rows)
    st.dataframe(df, use_container_width=True, hide_index=True)
