import streamlit as st
import pandas as pd
from pathlib import Path
from vortex.scanner import scan_path, scan_upload
from vortex.storage import initialize_db, save_scan, get_history, get_quarantine
from vortex.quarantine import quarantine_file, restore_file
from vortex.monitor import start_monitor, stop_monitor, monitor_status
from vortex.ml import MODEL_PATH

st.set_page_config(page_title="VORTEX | AI Antivirus", page_icon="🛡️", layout="wide")
initialize_db()
st.markdown("""<style>
.stApp{background:radial-gradient(circle at 15% 5%,#172554 0,#080d1b 42%,#050811 100%);color:#e5e7eb}
[data-testid="stMetric"]{background:#101a2d;border:1px solid #243650;padding:16px;border-radius:14px}
section[data-testid="stSidebar"]{background:#0b1324}
h1,h2,h3{color:#e5f0ff}
div.stButton>button{border-radius:9px;border:1px solid #2563eb;background:#12366b;color:white}
</style>""", unsafe_allow_html=True)
st.title("🛡️ VORTEX")
st.caption("AI-assisted endpoint protection · Detect. Defend. Dominate.")
page = st.sidebar.radio("Navigation", ["Overview", "Scan files", "Quarantine", "Live monitor", "Scan history", "About"])
history = get_history()
quarantined = get_quarantine()

if page == "Overview":
    st.subheader("Security overview")
    a,b,c,d = st.columns(4)
    a.metric("Recorded scans", len(history))
    b.metric("Quarantined files", len(quarantined))
    c.metric("Live monitor", "Running" if monitor_status()["running"] else "Stopped")
    d.metric("ML model", "Loaded" if MODEL_PATH.is_file() else "Not trained")
    st.info("A clean result is not proof that a file is safe.")
    st.markdown("### Protection layers")
    st.write("SHA-256 fingerprinting · EICAR test signature · YARA rules · Optional trained ML model · Quarantine and recovery")
    if not MODEL_PATH.is_file():
        st.warning("The ML classifier is not trained yet. Follow the README training instructions with a validated labelled dataset. Current scans use signature and heuristic indicators.")
elif page == "Scan files":
    st.subheader("File scanner")
    uploaded = st.file_uploader("Upload a file for analysis")
    if uploaded and st.button("Analyze uploaded file"):
        result = scan_upload(uploaded.getvalue(), uploaded.name)
        save_scan(result)
        st.session_state["last_result"] = result
    target = st.text_input("Local file or directory", placeholder="C:/Users/You/Downloads")
    recursive = st.checkbox("Include subdirectories", value=True)
    if st.button("Start local scan", type="primary", disabled=not target.strip()):
        with st.spinner("Scanning selected path..."):
            results = scan_path(target.strip(), recursive=recursive)
        for result in results:
            save_scan(result)
        st.session_state["scan_results"] = results
    results = st.session_state.get("scan_results", [])
    if results:
        st.dataframe(pd.DataFrame(results), use_container_width=True, hide_index=True)
        candidates = [item for item in results if item.get("path") and item.get("risk_score", 0) >= 25]
        if candidates:
            selected = st.selectbox("Select a suspicious file to quarantine", candidates, format_func=lambda item: item["path"])
            if st.button("Move selected file to quarantine"):
                try:
                    quarantine_file(selected["path"])
                    st.success("File moved to the local quarantine vault.")
                except Exception as exc:
                    st.error(str(exc))
    if st.session_state.get("last_result"):
        st.json(st.session_state["last_result"])
elif page == "Quarantine":
    st.subheader("Quarantine vault")
    items = get_quarantine()
    if not items:
        st.success("No files are currently quarantined.")
    for item in items:
        with st.container(border=True):
            st.write(item["original_path"])
            st.caption("Stored as " + item["stored_path"])
            if st.button("Restore", key="restore_" + str(item["id"])):
                if restore_file(item["id"]):
                    st.success("File restored.")
                    st.rerun()
                else:
                    st.error("Restore failed. The original path may already exist.")
elif page == "Live monitor":
    st.subheader("Real-time directory monitor")
    status = monitor_status()
    st.write("Status:", "Running" if status["running"] else "Stopped")
    directory = st.text_input("Directory to monitor", value=str(Path.home() / "Downloads"))
    left,right = st.columns(2)
    if left.button("Start monitoring"):
        try:
            start_monitor(directory)
            st.success("Monitoring started.")
        except Exception as exc:
            st.error(str(exc))
    if right.button("Stop monitoring"):
        stop_monitor()
        st.success("Monitoring stopped.")
    st.warning("Monitoring runs only while this Streamlit process is active. It does not block execution.")
elif page == "Scan history":
    st.subheader("Recent scan history")
    st.dataframe(pd.DataFrame(history), use_container_width=True, hide_index=True) if history else st.info("No scans recorded.")
else:
    st.subheader("About VORTEX")
    st.write("VORTEX is an educational defensive file-analysis prototype.")
    st.warning("It is not a certified antivirus product and must not be your only security control.")
