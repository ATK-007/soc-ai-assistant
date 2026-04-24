import streamlit as st
import pandas as pd
import plotly.express as px
import google.generativeai as genai
import time

st.set_page_config(page_title="AI SOC Analyst Assistant", page_icon="🛡️", layout="wide")

st.title("🛡️ AI-Powered SOC Analyst Assistant")
st.markdown("Analyze logs, detect threats in real-time, and auto-generate incident response playbooks using Generative AI.")

# ---- SIDEBAR ----
st.sidebar.header("Data Source")
data_source = st.sidebar.radio("Select Data Source", ["Use Sample Data", "Upload Log File (CSV)"])
uploaded_file = None
if data_source == "Upload Log File (CSV)":
    uploaded_file = st.sidebar.file_uploader("Upload CSV", type=["csv"])

st.sidebar.markdown("---")
st.sidebar.header("AI Configuration")
ai_mode = st.sidebar.radio("AI Mode", ["Mock AI (Free/Local)", "Gemini API (Live)"])
api_key = ""
if ai_mode == "Gemini API (Live)":
    api_key = st.sidebar.text_input("Enter Google Gemini API Key", type="password")
    if api_key:
        genai.configure(api_key=api_key)

# ---- LOG LOADING ----
@st.cache_data
def load_data(file):
    if file is not None:
        return pd.read_csv(file)
    else:
        return pd.read_csv("sample_logs.csv")

if data_source == "Upload Log File (CSV)" and uploaded_file is None:
    st.info("Waiting for file upload...")
    st.stop()

df = load_data(uploaded_file if data_source == "Upload Log File (CSV)" else None)
df['Timestamp'] = pd.to_datetime(df['Timestamp'])

# ---- THREAT DETECTION HEURISTICS ----
def detect_threats(data):
    # Flag suspicious events based on predefined heuristics
    suspicious_actions = ["Login Failed", "SQL Injection Detected", "Port Scan", "Malware Detected"]
    flagged = data[data['Action'].isin(suspicious_actions)]
    return flagged

flagged_df = detect_threats(df)

# ---- DASHBOARD METRICS ----
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events", len(df))
col2.metric("Flagged Threats", len(flagged_df), delta_color="inverse")
col3.metric("Unique Source IPs", df['Source IP'].nunique())
col4.metric("Unique Target IPs", df['Destination IP'].nunique())

st.markdown("---")

# ---- VISUALIZATIONS ----
col_viz1, col_viz2 = st.columns(2)

with col_viz1:
    st.subheader("Events Over Time")
    if not df.empty:
        events_timeline = df.groupby([df['Timestamp'].dt.floor('Min'), 'Action']).size().reset_index(name='Count')
        fig_timeline = px.line(events_timeline, x='Timestamp', y='Count', color='Action', title="Event Frequency Timeline")
        st.plotly_chart(fig_timeline, use_container_width=True)

with col_viz2:
    st.subheader("Top Threat Sources (IPs)")
    if not flagged_df.empty:
        top_ips = flagged_df['Source IP'].value_counts().reset_index()
        top_ips.columns = ['Source IP', 'Threat Count']
        fig_ips = px.bar(top_ips, x='Source IP', y='Threat Count', title="Most frequent Attack Origins", color='Threat Count', color_continuous_scale="Reds")
        st.plotly_chart(fig_ips, use_container_width=True)

# ---- LOG VIEWER ----
st.subheader("Raw Log Data")
st.dataframe(df.style.apply(lambda x: ['background: #ffcccc' if x['Action'] in ["Login Failed", "SQL Injection Detected", "Port Scan"] else '' for i in x], axis=1), use_container_width=True)

st.markdown("---")

# ---- AI INCIDENT RESPONSE ----
st.header("🤖 AI Incident Reporter & Responder")
st.markdown("Select detected threats and generate a comprehensive Incident Response Playbook.")

if not flagged_df.empty:
    st.dataframe(flagged_df, use_container_width=True)
    
    if st.button("Generate IR Playbook with AI", type="primary"):
        with st.spinner("Analyzing threat patterns and generating playbook..."):
            threat_summary = flagged_df['Action'].value_counts().to_dict()
            sample_logs_str = flagged_df.head(5).to_string()
            
            prompt = f"""
            You are an expert Security Operations Center (SOC) Analyst. Review the following flagged security events:
            Threat Summary: {threat_summary}
            
            Sample Logs:
            {sample_logs_str}
            
            Provide a professional Incident Report with:
            1. Executive Summary of the Attack
            2. Potential Impact
            3. Immediate Remediation Steps (Playbook constraints)
            4. Long-term Security Recommendations
            """
            
            if ai_mode == "Gemini API (Live)" and api_key:
                try:
                    model = genai.GenerativeModel('gemini-pro')
                    response = model.generate_content(prompt)
                    st.success("Analysis Complete!")
                    st.markdown("### AI Incident Report")
                    st.markdown(response.text)
                except Exception as e:
                    st.error(f"Error accessing Gemini API: {e}")
            elif ai_mode == "Gemini API (Live)" and not api_key:
                st.warning("Please enter your Gemini API Key in the sidebar to use the Live AI mode.")
            else:
                # MOCK AI RESPONSE
                time.sleep(2) # Simulate processing time
                st.success("Analysis Complete! (Mock Mode)")
                st.markdown("### AI Incident Report")
                st.markdown("""
                **1. Executive Summary of the Attack**
                Based on the analysis, a coordinated attack was detected originating from IP `203.0.113.45` and `198.51.100.12`. It specifically targets the server at `10.0.0.5` and `10.0.0.10`. The attack vectors correlate to a distributed brute-force login pattern aimed at multiple admin-level accounts, followed by SQL Injection attempts targeting backend databases.

                **2. Potential Impact**
                - **Data Breach**: If the SQL injection is successful, the attacker could dump sensitive customer databases.
                - **Account Compromise**: Active brute force could lead to account takeover, granting privileged access to the network structure.
                - **Service Disruption**: High frequency of port scanning and database queries might induce localized Denial of Service (DoS) states.

                **3. Immediate Remediation Steps (Playbook)**
                - **Enforce IP Block**: Immediately add `203.0.113.45` and `198.51.100.12` to the firewall denylist (perimeter and internal).
                - **Reset Affected Credentials**: Force a password reset on accounts: `root`, `admin`, `administrator`, `test`.
                - **WAF Ruleset Update**: Ensure Web Application Firewall (WAF) rule sets specifically block incoming requests capturing patterns `1' OR '1'='1` and `UNION SELECT`.

                **4. Long-term Security Recommendations**
                - Implement Account Lockout Policies (e.g., lock after 3 failed attempts).
                - Enforce Multi-Factor Authentication (MFA) across all remote access nodes.
                - Parameterize SQL queries on all web-facing applications to mitigate SQLi inherently.
                """)
else:
    st.success("No threats detected in the current logs. System is secure.")
