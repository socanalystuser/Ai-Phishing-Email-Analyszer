import json
from datetime import datetime, timezone

import streamlit as st

from analyzer import analyze_email
from ollama_client import explain_with_ollama, OllamaError

st.set_page_config(page_title="AI Phishing Email Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ AI Phishing Email Analyzer")
st.caption("Local-first phishing triage • Python detection rules + Ollama explanation")
st.warning(
    "Safety lab: use fake or sanitized emails only. Do not paste confidential customer data. "
    "This tool does not open, fetch, or visit extracted URLs."
)

SAMPLES = {
    "Choose a sample…": {"sender": "", "subject": "", "body": ""},
    "Suspicious: urgent account verification": {
        "sender": "security@example-mail.test",
        "subject": "URGENT: Verify your account within 24 hours",
        "body": (
            "Dear customer, your account will be suspended today. Verify your password immediately "
            "to avoid permanent access loss. Open http://198.51.100.23/verify and confirm your account. "
            "You have won a reward; act now. Do not contact support."
        ),
    },
    "Likely legitimate: routine team update": {
        "sender": "team@example.org",
        "subject": "Agenda for Friday's team meeting",
        "body": (
            "Hello team, attached is the agenda for Friday's meeting. Please review the project "
            "milestones and bring any questions. If you cannot attend, reply to this email."
        ),
    },
}

with st.sidebar:
    st.header("Sample emails")
    selected_sample = st.selectbox("Load a safe demonstration sample", list(SAMPLES.keys()))
    if st.button("Load sample", use_container_width=True):
        sample = SAMPLES[selected_sample]
        st.session_state["sender"] = sample["sender"]
        st.session_state["subject"] = sample["subject"]
        st.session_state["body"] = sample["body"]
    st.divider()
    st.markdown("**Local AI requirement**")
    st.code("ollama pull llama3.2\nollama serve", language="powershell")
    st.caption("If Ollama is already running as a Windows service, you may not need to run `ollama serve`.")

with st.form("email_form"):
    sender = st.text_input("Sender email address", key="sender", placeholder="security@example-mail.test")
    subject = st.text_input("Email subject", key="subject", placeholder="Urgent account verification")
    body = st.text_area(
        "Email body (plain text)",
        key="body",
        height=240,
        placeholder="Paste a fake or sanitized email body here…",
    )
    submitted = st.form_submit_button("Analyze email", type="primary", use_container_width=True)

if submitted:
    if not sender.strip() and not subject.strip() and not body.strip():
        st.error("Enter at least a sender, subject, or email body.")
        st.stop()

    result = analyze_email(sender=sender, subject=subject, body=body)
    st.session_state["last_result"] = result
    with st.spinner("Asking the local Ollama model to explain the findings…"):
        try:
            explanation = explain_with_ollama(result, model="llama3.2")
            st.session_state["last_explanation"] = explanation
            st.session_state["ollama_error"] = None
        except OllamaError as exc:
            st.session_state["last_explanation"] = None
            st.session_state["ollama_error"] = str(exc)

result = st.session_state.get("last_result")
if result:
    st.divider()
    st.subheader("Analysis result")
    c1, c2, c3 = st.columns(3)
    c1.metric("Risk score", f'{result["risk_score"]}/100')
    c2.metric("Risk level", result["risk_level"])
    c3.metric("URLs extracted", len(result["urls"]))

    if result["risk_level"] == "High":
        st.error("High risk: treat as suspicious and follow your organization's reporting process.")
    elif result["risk_level"] == "Medium":
        st.warning("Medium risk: review the indicators before taking action.")
    else:
        st.success("Low risk under these rules. This is not proof that the email is safe.")

    st.subheader("Detected indicators")
    if result["indicators"]:
        for item in result["indicators"]:
            st.markdown(f"- **{item['severity']} — {item['name']}** (+{item['points']} points): {item['evidence']}")
    else:
        st.info("No configured indicators matched. Detection rules can miss new or targeted phishing.")

    st.subheader("Extracted URLs")
    if result["urls"]:
        st.caption("URLs are shown as text only. They have not been opened or checked online.")
        for url in result["urls"]:
            st.code(url, language=None)
    else:
        st.write("No URLs found.")

    st.subheader("Local AI explanation (Ollama)")
    explanation = st.session_state.get("last_explanation")
    ollama_error = st.session_state.get("ollama_error")
    if explanation:
        st.write(explanation)
    elif ollama_error:
        st.error(f"Ollama explanation unavailable: {ollama_error}")
        st.info("Start Ollama, pull the configured model, and analyze the email again.")
    else:
        st.info("Submit an email to run the Python analysis and local AI explanation.")

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "AI Phishing Email Analyzer",
        "sender": sender,
        "subject": subject,
        "analysis": result,
        "ollama_explanation": explanation,
        "disclaimer": "Heuristic triage only; not a guarantee of safety. URLs were not opened.",
    }
    st.download_button(
        "Download JSON risk report",
        data=json.dumps(report, indent=2),
        file_name="phishing_risk_report.json",
        mime="application/json",
        use_container_width=True,
    )

st.divider()
st.caption("Educational project only. Do not use the score as the sole basis for a security decision.")
