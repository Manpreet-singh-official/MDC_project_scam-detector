import os
import requests
import pandas as pd
import streamlit as st

try:
    secret_api_url = st.secrets.get("API_BASE_URL", "")
except Exception:
    secret_api_url = ""

API = (
    os.getenv("API_BASE_URL")
    or secret_api_url
    or "http://127.0.0.1:8000"
).rstrip("/")
st.set_page_config(page_title="Sentinel | Scam Detector", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown(r"""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');
:root { --ink:#172033; --muted:#718096; --blue:#4f46e5; --line:#e7eaf2; }
.stApp { background:linear-gradient(180deg,#f7f8fc 0%,#f3f5fb 100%); color:var(--ink); font-family:'DM Sans',sans-serif; }
.block-container { max-width:1240px; padding-top:2rem; padding-bottom:3rem; }
[data-testid="stSidebar"] { background:#111827; border-right:1px solid #273247; }
[data-testid="stSidebar"] * { color:#e5eaf5 !important; }
[data-testid="stSidebar"] [data-testid="stRadio"] label { padding:7px 10px; border-radius:9px; }
[data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background:#263247; }
h1,h2,h3 { font-family:'Space Grotesk',sans-serif !important; letter-spacing:-.035em; color:#172033; }
.hero { background:linear-gradient(115deg,#172554 0%,#312e81 55%,#4f46e5 100%); padding:30px 34px; border-radius:20px; color:white; margin-bottom:24px; box-shadow:0 16px 36px rgba(49,46,129,.16); }
.hero h1 { color:white !important; font-size:2.15rem; margin:0 0 8px 0; }
.hero p { color:#dbeafe; margin:0; font-size:1rem; }
.eyebrow { text-transform:uppercase; letter-spacing:.13em; font-size:.72rem; font-weight:800; color:#a5b4fc; margin-bottom:10px; }
.panel { background:white; border:1px solid var(--line); border-radius:16px; padding:21px 23px; box-shadow:0 5px 18px rgba(31,41,55,.035); }
.panel-title { font-family:'Space Grotesk',sans-serif; font-weight:700; font-size:1.08rem; margin-bottom:5px; color:#172033; }
.muted { color:#718096; font-size:.9rem; }
.pill { display:inline-block; padding:5px 10px; border-radius:99px; background:#eef2ff; color:#4338ca; font-size:.76rem; font-weight:700; }
div.stButton > button { border-radius:10px; font-weight:700; border:1px solid #dfe3ee; min-height:2.7rem; }
div.stButton > button[kind="primary"] { background:linear-gradient(110deg,#4f46e5,#6366f1); border:0; color:white; }
.stTextInput input,.stTextArea textarea { border-radius:10px; background:#fff; }
[data-testid="stMetric"] { background:white; border:1px solid var(--line); padding:17px 18px; border-radius:14px; box-shadow:0 5px 18px rgba(31,41,55,.035); }
[data-testid="stMetricLabel"] { color:#718096; }
[data-testid="stMetricValue"] { color:#172033; font-family:'Space Grotesk',sans-serif; }
hr { border-color:#e7eaf2; }
footer {visibility:hidden;}
</style>
""", unsafe_allow_html=True)


def call(method, path, **kwargs):
    headers = kwargs.pop("headers", {})
    token = st.session_state.get("access_token")
    if token and not path.startswith("/admin/"):
        headers = {**headers, "Authorization": f"Bearer {token}"}
    try:
        response = requests.request(method, API + path, timeout=30, headers=headers, **kwargs)
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except Exception:
                detail = response.text
            st.error(f"Request failed ({response.status_code}): {detail}")
            return None
        return response.json()
    except requests.RequestException:
        st.error("Backend is not connected. Start the FastAPI server in a separate terminal, then refresh this page.")
        return None


def hero(kicker, heading, description):
    st.markdown(f'<div class="hero"><div class="eyebrow">{kicker}</div><h1>{heading}</h1><p>{description}</p></div>', unsafe_allow_html=True)


def panel_heading(title, subtitle=""):
    st.markdown(f'<div class="panel-title">{title}</div><div class="muted">{subtitle}</div>', unsafe_allow_html=True)


if "user" not in st.session_state:
    st.session_state.user = None
if "admin_feedback" not in st.session_state:
    st.session_state.admin_feedback = []

with st.sidebar:
    st.markdown("<div style='font-family:Space Grotesk;font-size:1.35rem;font-weight:800;padding:8px 0 2px'>🛡️ SENTINEL</div><div style='font-size:.76rem;color:#9ca3af!important;letter-spacing:.12em'>SCAM DETECTOR</div>", unsafe_allow_html=True)
    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
    health = call("GET", "/health")
    if health and health.get("model_ready"):
        st.markdown("""
    <div style="
        font-family: 'Space Grotesk', sans-serif;
        font-size: 15px;
        font-weight: 700;
        color: #ffffff;
        padding: 12px;
        background: linear-gradient(135deg, #1e40af, #2563eb);
        border: 1px solid #60a5fa;
        border-radius: 10px;
        box-shadow: 0 3px 12px rgba(37,99,235,0.35);
    ">
        <span style="color:#4ade80;">●</span>
        &nbsp; Detection engine online
    </div>
    """, unsafe_allow_html=True)
    elif health:
        st.warning("Model needs training")
    else:
        st.caption("Checking backend connection…")
    st.markdown("---")
    pages = ["Overview", "SMS Analysis", "URL Analysis", "Scan History", "Admin Console"]
    if not st.session_state.user:
        pages = ["Sign in / Register"] + pages
    requested_page = st.session_state.pop("goto_page", "Overview")
    page = st.radio("WORKSPACE", pages, index=pages.index(requested_page) if requested_page in pages else 0, label_visibility="collapsed")
    st.markdown("---")
    if st.session_state.user:
        st.markdown(f"<div style='font-size:.78rem;color:#9ca3af!important'>SIGNED IN AS</div><b>{st.session_state.user}</b>", unsafe_allow_html=True)
        if st.button("Sign out", use_container_width=True):
            st.session_state.user = None
            st.session_state.access_token = None
            st.session_state.pop("last_sms", None)
            st.session_state.pop("last_url", None)
            st.rerun()
    st.caption(". MDC MINOR PROJECT ·")

user = st.session_state.user

if page == "Sign in / Register":
    hero("SECURITY WORKSPACE", "Welcome to Sentinel", "A unified workspace for identifying suspicious messages and potentially unsafe links.")
    left, right = st.columns([1.05, .95], gap="large")
    with left:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_heading("Access your workspace", "Sign in to continue or create a demo account.")
        tab1, tab2 = st.tabs(["Sign in", "Create account"])
        with tab1:
            username = st.text_input("Username", key="login_user")
            password = st.text_input("Password (minimum 8 characters)", type="password", key="login_pass")
            if st.button("Sign in", type="primary", use_container_width=True):
                result = call("POST", "/auth/login", json={"username": username, "password": password})
                if result:
                    st.session_state.user = result["username"]
                    st.session_state.access_token = result["access_token"]
                    st.success("Signed in successfully.")
                    st.rerun()
        with tab2:
            new_user = st.text_input("Choose a username", key="new_user")
            new_pass = st.text_input("Choose a password (minimum 8 characters)", type="password", key="new_pass")
            if st.button("Create account", use_container_width=True):
                result = call("POST", "/auth/signup", json={"username": new_user, "password": new_pass})
                if result:
                    st.success("Account created. You can now sign in.")
        st.markdown('</div>', unsafe_allow_html=True)
    with right:
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_heading("What this system checks", "Two analysis modules in one application.")
        st.markdown("**📩 SMS intelligence**\n\nClassifies message text using a trained machine-learning model and checks urgency-related language.")
        st.markdown("---")
        st.markdown("**🔗 URL risk analysis**\n\nChecks URL patterns and warning indicators to estimate a risk level.")
        st.markdown("---")
        st.markdown("**🔁 Reviewed feedback loop**\n\nUser feedback can be reviewed by an administrator before it is considered for retraining.")
        st.caption("Note: This is an academic prototype. A low-risk result does not guarantee safety.")
        st.markdown('</div>', unsafe_allow_html=True)

elif page == "Admin Console":
    hero("MODEL GOVERNANCE", "Admin console", "Review user feedback and manage controlled model updates.")
    token = st.text_input("Administrator access token", type="password")
    headers = {"x-admin-token": token}
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Load feedback", type="primary", use_container_width=True):
            rows = call("GET", "/admin/feedback", headers=headers)
            if rows is not None:
                st.session_state.admin_feedback = rows
    with c2:
        if st.button("View model report", use_container_width=True):
            report = call("GET", "/admin/model-info", headers=headers)
            if report is not None:
                st.json(report)
    rows = st.session_state.admin_feedback
    if rows:
        st.subheader("Feedback review queue")
        for item in rows:
            with st.expander(f"Feedback #{item['id']} · {item['status'].upper()} · suggested {item['suggested_label']}"):
                st.write("**Message:**", item["content"])
                st.write("**Model prediction:**", item["prediction"])
                st.write("**User suggestion:**", item["suggested_label"])
                if item["status"] == "pending":
                    a, b = st.columns(2)
                    if a.button("Approve feedback", key=f"approve_{item['id']}", type="primary"):
                        if call("POST", f"/admin/review/{item['id']}?decision=approved", headers=headers):
                            st.success("Approved.")
                            st.rerun()
                    if b.button("Reject feedback", key=f"reject_{item['id']}"):
                        if call("POST", f"/admin/review/{item['id']}?decision=rejected", headers=headers):
                            st.success("Rejected.")
                            st.rerun()
    else:
        st.info("Load feedback to view submissions awaiting review.")
    st.markdown("---")
    st.subheader("Controlled model retraining")
    st.warning("Only approved feedback is used. The new model is promoted only when its holdout accuracy is not lower than the current model.")
    if st.button("Run retraining", type="primary"):
        result = call("POST", "/admin/retrain", headers=headers)
        if result:
            st.json(result)
            if result.get("promoted"):
                st.success("New model version promoted.")
            else:
                st.info("The current model was retained.")

else:
    if not user:
        st.warning("Please sign in to access the workspace.")
        st.stop()

    if page == "Overview":
        hero("YOUR SECURITY OVERVIEW", f"Good to see you, {user}.", "Monitor your checks and quickly analyze a suspicious message or link.")
        stats = call("GET", "/stats")
        if stats:
            a, b, c = st.columns(3)
            a.metric("Total analyses", stats["total_scans"])
            b.metric("Flagged items", stats["suspicious_scans"])
            c.metric("Other results", max(0, stats["total_scans"] - stats["suspicious_scans"]))
        st.markdown("### Quick actions")
        a, b = st.columns(2, gap="large")
        with a:
            st.markdown('<div class="panel">', unsafe_allow_html=True)
            panel_heading("📩 Analyze a message", "Check suspicious SMS or message text.")
            st.markdown("Identify likely spam patterns and urgency signals.")
            if st.button("Open SMS analysis →", use_container_width=True):
                st.session_state.goto_page = "SMS Analysis"
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
        with b:
            st.markdown('<div class="panel">', unsafe_allow_html=True)
            panel_heading("🔗 Analyze a link", "Review URL structure for warning indicators.")
            st.markdown("Get a risk score with the reasons behind it.")
            if st.button("Open URL analysis →", use_container_width=True):
                st.session_state.goto_page = "URL Analysis"
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
        st.markdown("### Recent activity")
        recent = call("GET", "/history")
        if recent:
            st.dataframe(pd.DataFrame(recent).head(5), use_container_width=True, hide_index=True)
        else:
            st.info("No analyses yet. Start with one of the quick actions above.")

    elif page == "SMS Analysis":
        hero("MESSAGE INTELLIGENCE", "SMS analysis", "Machine-learning classification with an additional urgency-language check.")
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_heading("Message input", "Paste the message you want to inspect. Avoid entering sensitive personal information.")
        message = st.text_area("Message content", height=170, placeholder="Paste a suspicious SMS or message here…", label_visibility="collapsed")
        if st.button("Analyze message", type="primary", use_container_width=True):
            if message.strip():
                result = call("POST", "/analyze", json={"text": message})
                if result:
                    st.session_state.last_sms = result
                    st.session_state.last_sms_text = message
            else:
                st.warning("Please enter a message first.")
        st.markdown('</div>', unsafe_allow_html=True)
        result = st.session_state.get("last_sms")
        if result:
            st.markdown("### Analysis result")
            is_spam = result["prediction"] == "spam"
            if is_spam:
                st.error("⚠️ Potential spam detected. Treat links, payment requests and urgent instructions with caution.")
            else:
                st.success("No spam pattern detected by the current model. This does not guarantee the message is safe.")
            a, b = st.columns(2)
            a.metric("Model classification", result["prediction"].upper())
            a.metric("Model confidence", f"{result['confidence']:.1%}")
            urgency = result.get("urgency", {})
            b.metric("Urgency indicator score", f"{urgency.get('score', 0)}/100")
            b.metric("Urgency indicator", urgency.get("level", "Not available").title())
            if urgency.get("matched_phrases"):
                st.markdown("**Urgency indicators**")
                for reason in urgency["matched_phrases"]:
                    st.write("•", reason)
            st.markdown("---")
            st.markdown("**Help improve the model**")
            st.caption("Your suggestion is sent for administrator review. It is not used for training automatically.")
            label = st.radio("What is the correct label?", ["ham", "spam"], horizontal=True)
            if st.button("Submit feedback", use_container_width=True):
                feedback = call("POST", "/feedback", json={"scan_id": result["scan_id"], "suggested_label": label})
                if feedback:
                    st.success("Feedback submitted for review.")

    elif page == "URL Analysis":
        hero("LINK INTELLIGENCE", "URL risk analysis", "Inspect a link for suspicious structural patterns and warning indicators.")
        st.markdown('<div class="panel">', unsafe_allow_html=True)
        panel_heading("URL input", "Enter the complete web address. Do not open a suspicious link to test it.")
        url = st.text_input("Website URL", placeholder="https://example.com/login", label_visibility="collapsed")
        if st.button("Analyze URL", type="primary", use_container_width=True):
            if url.strip():
                result = call("POST", "/analyze-url", json={"url": url})
                if result:
                    st.session_state.last_url = result
                    st.session_state.last_url_text = url
            else:
                st.warning("Please enter a URL first.")
        st.markdown('</div>', unsafe_allow_html=True)
        result = st.session_state.get("last_url")
        if result:
            st.markdown("### Analysis result")
            score = int(result.get("score", 0))
            level = result.get("level", "unknown")
            if level.lower() in ("high", "dangerous", "critical"):
                st.error(f"High-risk indicators found · {level.upper()}")
            elif level.lower() in ("medium", "suspicious", "moderate"):
                st.warning(f"Caution advised · {level.upper()}")
            else:
                st.info(f"No major warning indicators found by current rules · {level.upper()}")
            st.metric("URL risk score", f"{score}/100")
            st.progress(min(100, max(0, score)))
            if result.get("reasons"):
                st.markdown("**Detected warning indicators**")
                for reason in result["reasons"]:
                    st.write("•", reason)
            else:
                st.write("No warning indicators were returned by the current rules.")
            st.caption("This module uses URL heuristics only; it does not query a live threat-intelligence or reputation service. A low score is not proof that a URL is safe.")

    elif page == "Scan History":
        hero("ACTIVITY LOG", "Scan history", "Review your latest message and URL analyses.")
        rows = call("GET", "/history")
        if rows:
            df = pd.DataFrame(rows)
            st.metric("Records available", len(df))
            st.dataframe(df, use_container_width=True, hide_index=True)
            csv = df.to_csv(index=False).encode("utf-8")
            st.download_button("Export history as CSV", csv, file_name="scam_detector_history.csv", mime="text/csv")
        elif rows == []:
            st.info("Your scan history is empty.")

st.markdown("<div style='text-align:center;color:#98a2b3;font-size:.78rem;padding-top:28px'>SENTINEL · SCAM DETECTOR · Academic prototype for awareness and demonstration</div>", unsafe_allow_html=True)
