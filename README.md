# 🛡️ AI-Powered SOC Analyst Assistant

![SOC AI Banner](soc_ai_banner.png)

A comprehensive, interactive Security Operations Center (SOC) dashboard that fuses traditional SIEM data with Generative AI technologies. Built using Python, Streamlit, and Pandas, this system rapidly ingests logs, highlights threats using heuristic filters, and generates context-aware Incident Response Playbooks via Google Gemini's AI model.

## 🚀 Features

- **Real-Time Threat Detection**: Employs heuristic filtering to immediately highlight failed logins, SQL injections, and network scans.
- **Unified Log Ingestion**: Upload typical SIEM `.csv` formats effortlessly or utilize the built-in simulated data.
- **Advanced Telemetry Visualizations**: Features interactive time-series plots and heatmaps with Plotly for granular tracking of malicious IPs.
- **🤖 Native AI Integration**: Generates instantaneous Executive Summaries, Impact Assessments, and Actionable Remediation Steps via the Google Gemini API.
- **Offline / Mock Mode**: A recruiter-friendly feature that simulates an AI analysis, offering a fully functional showcase environment without needing an active API configuration.

## 🛠️ Stack & Skills

- **Languages:** Python
- **Libraries:** Streamlit, Pandas, Plotly Express
- **AI/ML:** Google Generative AI (Gemini)
- **Domain Skills:** SIEM Principles, Log Analytics, Incident Response Procedures, Alert Triage

## ⚙️ Quick Start Installation

1. **Clone the Repository**
   ```bash
   git clone https://github.com/ATK-007/soc-ai-assistant.git
   cd soc-ai-assistant
   ```

2. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Launch the Dashboard**
   ```bash
   streamlit run app.py
   ```

4. **Navigate to the App**
   Open your browser to `http://localhost:8501`. Enter your Gemini API key in the sidebar for live AI insights, or stick to the simulated 'Mock AI' for quick demonstrations.

*Created by [Atmakuri Ashish](https://github.com/ATK-007)*
