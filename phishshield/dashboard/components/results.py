import streamlit as st
import plotly.graph_objects as go

def show_results(result):
    prob = result["probability"]
    is_phishing = result["is_phishing"]
    risk = result["risk_level"]

    risk_colors = {"LOW": "#48bb78", "MEDIUM": "#ecc94b", "HIGH": "#ed8936", "CRITICAL": "#fc8181"}
    color = risk_colors.get(risk, "#718096")

    if is_phishing:
        st.error(f"### ⚠️  PHISHING DETECTED — Risk: {risk}")
    else:
        st.success(f"### ✅  SAFE URL — Risk: {risk}")

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Probability", f"{prob*100:.1f}%")
    col2.metric("Risk Level", risk)
    col3.metric("Confidence", result.get("confidence", "—"))
    col4.metric("Features Analyzed", result.get("feature_count", len(result.get("features", {}))))

    col_gauge, col_feat = st.columns([1, 1])

    with col_gauge:
        fig = go.Figure(go.Indicator(
            mode="gauge+number+delta",
            value=prob * 100,
            delta={"reference": 50},
            title={"text": "Phishing Probability", "font": {"size": 16, "color": "#e2e8f0"}},
            number={"suffix": "%", "font": {"color": "#e2e8f0"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#718096"},
                "bar": {"color": color},
                "bgcolor": "#141927",
                "bordercolor": "#2d3748",
                "steps": [
                    {"range": [0, 30],  "color": "rgba(72,187,120,0.15)"},
                    {"range": [30, 60], "color": "rgba(236,201,75,0.15)"},
                    {"range": [60, 80], "color": "rgba(237,137,54,0.15)"},
                    {"range": [80, 100],"color": "rgba(252,129,129,0.15)"},
                ],
                "threshold": {
                    "line": {"color": color, "width": 3},
                    "thickness": 0.85,
                    "value": prob * 100
                }
            }
        ))
        fig.update_layout(
            paper_bgcolor="#0a0e1a",
            plot_bgcolor="#0a0e1a",
            font={"color": "#e2e8f0"},
            height=280,
            margin=dict(t=40, b=20, l=20, r=20)
        )
        st.plotly_chart(fig, use_container_width=True)

    with col_feat:
        features = result.get("features", {})
        # Show top suspicious indicators
        highlight_keys = [
            "suspicious_keyword_count", "has_ip_address", "is_url_shortener",
            "is_suspicious_tld", "uses_https", "url_entropy",
            "num_dots", "num_subdomains", "has_login_keyword", "has_brand_keyword"
        ]
        display = {k: features[k] for k in highlight_keys if k in features}
        st.markdown("**Key Indicators**")
        df_rows = []
        for k, v in display.items():
            label = k.replace("_", " ").title()
            val = "Yes" if v == 1 and k.startswith(("has_", "is_", "uses_")) else f"{v:.2f}" if isinstance(v, float) else str(int(v))
            flag = "🔴" if (k.startswith(("has_ip", "is_suspicious", "has_login", "has_brand")) and v > 0) or (k == "suspicious_keyword_count" and v > 0) else "🟢" if (k == "uses_https" and v == 1) else "⚪"
            df_rows.append({"Indicator": f"{flag} {label}", "Value": val})
        import pandas as pd
        st.dataframe(pd.DataFrame(df_rows), use_container_width=True, hide_index=True, height=260)
