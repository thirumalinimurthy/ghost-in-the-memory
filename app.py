
import streamlit as st
import pandas as pd
import html

from src.memory_engine import (
    initialize_database,
    add_memory,
    get_all_memories,
    get_audit_history,
    update_memory_status
)

from src.integrity import (
    initialize_integrity,
    verify_integrity
)

from src.detector import analyze_memory


# =========================================================
# PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="GHOST — Memory Security",
    page_icon="👻",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =========================================================
# DESIGN SYSTEM
# =========================================================

st.markdown("""
<style>

@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #10120F;
    --panel: #191D18;
    --panel2: #22271F;
    --line: #343B30;
    --lime: #C6F36B;
    --text: #F1F2E9;
    --muted: #929B89;
    --red: #FF7474;
    --purple: #B7A5FF;
}

.stApp {
    background: var(--bg);
    color: var(--text);
    font-family: 'Manrope', sans-serif;
}

.block-container {
    max-width: 1500px;
    padding: 2rem 3rem 3rem;
}

[data-testid="stSidebar"] {
    background: #151913;
    border-right: 1px solid var(--line);
}

[data-testid="stSidebar"] > div:first-child {
    padding-top: 2rem;
}

[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label {
    color: var(--muted);
}

hr {
    border-color: var(--line) !important;
}

h1, h2, h3 {
    color: var(--text) !important;
    letter-spacing: -1px;
}

p {
    color: var(--muted);
}

.ghost-brand {
    font-size: 31px;
    font-weight: 800;
    letter-spacing: -2px;
    color: var(--text);
}

.ghost-brand span {
    color: var(--lime);
}

.ghost-subtitle {
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 3px;
    color: var(--muted);
    margin-top: 3px;
}

.eyebrow {
    font-family: 'DM Mono', monospace;
    color: var(--lime);
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
}

.hero-title {
    font-size: clamp(36px, 5vw, 62px);
    line-height: 1.04;
    font-weight: 800;
    letter-spacing: -3px;
    color: var(--text);
    margin: 10px 0;
}

.hero-title span {
    color: var(--lime);
}

.hero-description {
    color: var(--muted);
    font-size: 14px;
    max-width: 650px;
    line-height: 1.8;
}

.panel {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 22px;
    margin-bottom: 12px;
}

.metric-label {
    font-family: 'DM Mono', monospace;
    color: var(--muted);
    font-size: 10px;
    letter-spacing: 1.5px;
    text-transform: uppercase;
}

.metric-value {
    font-size: 35px;
    font-weight: 800;
    letter-spacing: -2px;
    color: var(--text);
    margin-top: 8px;
}

.metric-caption {
    color: var(--muted);
    font-size: 12px;
    margin-top: 5px;
}

.memory-card {
    background: linear-gradient(145deg, #22271F, #171B16);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 19px;
    min-height: 165px;
    height: 100%;
}

.memory-card:hover {
    border-color: var(--lime);
}

.card-key {
    color: var(--lime);
    font-family: 'DM Mono', monospace;
    font-size: 11px;
    letter-spacing: 1px;
}

.card-content {
    color: var(--text);
    font-size: 15px;
    font-weight: 600;
    margin-top: 15px;
    line-height: 1.6;
    overflow-wrap: anywhere;
}

.card-meta {
    color: var(--muted);
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    margin-top: 16px;
}

.status-pill {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 30px;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    background: #292E26;
    color: var(--lime);
}

.threat-box {
    background: #201E19;
    border: 1px solid #55482C;
    border-radius: 15px;
    padding: 22px;
}

.audit-item {
    border-left: 2px solid var(--lime);
    padding: 5px 0 18px 17px;
    margin-left: 5px;
}

.audit-action {
    color: var(--text);
    font-weight: 700;
    font-size: 13px;
}

.audit-details {
    color: var(--muted);
    font-size: 12px;
    margin-top: 5px;
}

.stButton > button {
    border-radius: 9px;
    border: 1px solid var(--line);
    background: var(--panel2);
    color: var(--text);
    font-weight: 700;
    padding: 9px 16px;
    transition: 0.2s ease;
}

.stButton > button:hover {
    border-color: var(--lime);
    color: var(--lime);
}

.stButton > button[kind="primary"] {
    background: var(--lime);
    color: #10120F;
    border: none;
}

.stTextInput input,
.stTextArea textarea,
.stSelectbox div[data-baseweb="select"] {
    background: var(--panel);
    color: var(--text);
    border-color: var(--line);
}

[data-testid="stMetric"] {
    background: var(--panel);
    border: 1px solid var(--line);
    padding: 17px;
    border-radius: 13px;
}

[data-testid="stMetricLabel"] {
    color: var(--muted);
}

[data-testid="stMetricValue"] {
    color: var(--text);
}

[data-testid="stDataFrame"] {
    border: 1px solid var(--line);
    border-radius: 12px;
}

footer {
    visibility: hidden;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# SESSION STATE
# =========================================================

if "last_analysis" not in st.session_state:
    st.session_state.last_analysis = None

if "last_message" not in st.session_state:
    st.session_state.last_message = None


# =========================================================
# INITIALIZE BACKEND
# =========================================================

initialize_database()
initialize_integrity()


def load_data():
    memories = get_all_memories()
    audit_events = get_audit_history()
    integrity = verify_integrity()
    return memories, audit_events, integrity


memories, audit_events, integrity = load_data()

total = len(memories)

approved = sum(m["status"] == "approved" for m in memories)
pending = sum(m["status"] == "pending" for m in memories)
review = sum(m["status"] == "review" for m in memories)
rejected = sum(m["status"] == "rejected" for m in memories)


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def safe(value):
    return html.escape(str(value))


def section_heading(eyebrow, heading, description):
    st.markdown(
        f"""
        <div class="eyebrow">{safe(eyebrow)}</div>
        <h1 style="font-size:37px; margin-bottom:5px;">
            {safe(heading)}
        </h1>
        <p style="margin-top:0;">{safe(description)}</p>
        """,
        unsafe_allow_html=True
    )


def metric_card(label, value, caption):
    st.markdown(
        f"""
        <div class="panel">
            <div class="metric-label">{safe(label)}</div>
            <div class="metric-value">{safe(value)}</div>
            <div class="metric-caption">{safe(caption)}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def memory_card(memory):
    status = memory.get("status", "unknown").upper()

    st.markdown(
        f"""
        <div class="memory-card">
            <div class="card-key">
                {safe(memory.get("memory_key", "Untitled"))}
            </div>
            <div class="card-content">
                {safe(memory.get("content", ""))}
            </div>
            <div class="card-meta">
                ID #{safe(memory.get("id", ""))}
                &nbsp; / &nbsp;
                {safe(status)}
                <br><br>
                SOURCE: {safe(memory.get("source", "unknown"))}
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )


# =========================================================
# SIDEBAR NAVIGATION
# =========================================================

with st.sidebar:

    st.markdown(
        """
        <div class="ghost-brand">GHOST<span>.</span></div>
        <div class="ghost-subtitle">MEMORY SECURITY SYSTEM</div>
        """,
        unsafe_allow_html=True
    )

    st.write("")
    st.markdown("---")

    st.markdown(
        '<div class="eyebrow">WORKSPACE</div>',
        unsafe_allow_html=True
    )

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Memory Vault",
            "Threat Lab",
            "Provenance",
            "Forensic Audit"
        ],
        label_visibility="collapsed"
    )

    st.markdown("---")

    st.markdown(
        '<div class="eyebrow">SYSTEM STATUS</div>',
        unsafe_allow_html=True
    )

    if integrity["valid"]:
        st.success("INTEGRITY VERIFIED")
    else:
        st.error("INTEGRITY WARNING")

    st.caption(f"{total} memories recorded")
    st.caption(f"{len(audit_events)} audit events")

    st.markdown("---")

    st.caption("GHOST / MEMORY SECURITY")
    st.caption("LOCAL PROTOTYPE · V1.0")


# =========================================================
# PAGE 1 — OVERVIEW
# =========================================================

if page == "Overview":

    st.markdown(
        """
        <div class="eyebrow">MEMORY INTELLIGENCE / CONTROL CENTRE</div>
        <div class="hero-title">
            Your memory.<br>
            <span>Under surveillance.</span>
        </div>
        <div class="hero-description">
            A security layer for AI memory systems.
            Track information, inspect suspicious changes,
            preserve provenance and verify audit history.
        </div>
        """,
        unsafe_allow_html=True
    )

    st.write("")
    st.write("")

    st.markdown(
        '<div class="eyebrow">SYSTEM OVERVIEW</div>',
        unsafe_allow_html=True
    )

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        metric_card("TOTAL MEMORIES", total, "Recorded memory entries")

    with c2:
        metric_card("APPROVED", approved, "Trusted entries")

    with c3:
        metric_card("PENDING / REVIEW", pending + review, "Awaiting decisions")

    with c4:
        metric_card("REJECTED", rejected, "Rejected entries")

    st.write("")

    left, right = st.columns([1.35, 1])

    with left:
        st.markdown(
            '<div class="panel"><div class="eyebrow">MEMORY DISTRIBUTION</div>',
            unsafe_allow_html=True
        )

        distribution = pd.DataFrame({
            "Status": ["Approved", "Pending", "Review", "Rejected"],
            "Count": [approved, pending, review, rejected]
        })

        if total > 0:
            st.bar_chart(
                distribution.set_index("Status"),
                color="#C6F36B"
            )
        else:
            st.info("Your memory vault is currently empty.")

        st.markdown("</div>", unsafe_allow_html=True)

    with right:
        st.markdown(
            '<div class="panel"><div class="eyebrow">INTEGRITY MONITOR</div>',
            unsafe_allow_html=True
        )

        if integrity["valid"]:
            st.markdown(
                """
                <h2 style="color:#C6F36B;">SYSTEM VERIFIED</h2>
                <p>All recorded audit events passed the current
                hash-chain verification.</p>
                """,
                unsafe_allow_html=True
            )
        else:
            st.markdown(
                """
                <h2 style="color:#FF7474;">INTEGRITY ALERT</h2>
                <p>The audit history requires investigation.</p>
                """,
                unsafe_allow_html=True
            )

        st.caption(integrity["message"])
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(
        '<div class="eyebrow">LATEST MEMORY ACTIVITY</div>',
        unsafe_allow_html=True
    )

    if memories:
        for memory in memories[:3]:
            memory_card(memory)
    else:
        st.info("No memories have been recorded yet.")


# =========================================================
# PAGE 2 — MEMORY VAULT
# =========================================================

elif page == "Memory Vault":

    section_heading(
        "MEMORY STORAGE / 01",
        "Memory Vault",
        "Explore, filter and manage recorded memory entries."
    )

    if not memories:
        st.info("Your vault is empty. Add a memory in the Threat Lab.")
    else:

        search = st.text_input(
            "SEARCH MEMORIES",
            placeholder="Search by memory key or content..."
        )

        statuses = sorted(set(m["status"] for m in memories))

        selected_status = st.selectbox(
            "FILTER BY STATUS",
            ["All"] + statuses
        )

        filtered = []

        for memory in memories:
            matches_search = (
                search.casefold() in memory["memory_key"].casefold()
                or search.casefold() in memory["content"].casefold()
            )

            matches_status = (
                selected_status == "All"
                or memory["status"] == selected_status
            )

            if matches_search and matches_status:
                filtered.append(memory)

        st.caption(f"{len(filtered)} matching memory entries")

        cols = st.columns(2)

        for index, memory in enumerate(filtered):
            with cols[index % 2]:
                memory_card(memory)

        st.markdown("---")

        st.markdown("### Review a memory")

        eligible = [
            m for m in memories
            if m["status"] in ("pending", "review")
        ]

        if eligible:

            options = {
                f'#{m["id"]} — {m["memory_key"]} ({m["status"]})': m["id"]
                for m in eligible
            }

            selected = st.selectbox(
                "Select a memory",
                list(options.keys())
            )

            selected_id = options[selected]

            approve_col, reject_col = st.columns(2)

            with approve_col:
                if st.button("Approve memory", type="primary"):
                    result = update_memory_status(
                        selected_id,
                        "approved"
                    )

                    if result:
                        st.success("Memory approved.")
                        st.rerun()
                    else:
                        st.error("Could not approve this memory.")

            with reject_col:
                if st.button("Reject memory"):
                    result = update_memory_status(
                        selected_id,
                        "rejected"
                    )

                    if result:
                        st.success("Memory rejected.")
                        st.rerun()
                    else:
                        st.error("Could not reject this memory.")

        else:
            st.info("There are no pending memories requiring review.")


# =========================================================
# PAGE 3 — THREAT LAB
# =========================================================

elif page == "Threat Lab":

    section_heading(
        "INPUT ANALYSIS / 02",
        "Threat Lab",
        "Inspect new information before adding it to your memory system."
    )

    st.markdown(
        """
        <div class="threat-box">
            <div class="eyebrow">ANALYSIS ENGINE / READY</div>
            <h2>Inspect before you remember.</h2>
            <p>Submit a memory entry to evaluate suspicious instruction
            patterns, source risk, repeated updates and conflicts.</p>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.write("")

    with st.form("threat_analysis_form"):

        memory_key = st.text_input(
            "MEMORY KEY",
            placeholder="e.g. preferred_language"
        )

        content = st.text_area(
            "MEMORY CONTENT",
            placeholder="Enter the information you want to store...",
            height=150
        )

        source = st.selectbox(
            "INFORMATION SOURCE",
            [
                "user_input",
                "trusted_system",
                "external_document",
                "unknown"
            ]
        )

        submitted = st.form_submit_button(
            "ANALYZE MEMORY",
            type="primary",
            use_container_width=True
        )

    if submitted:

        if not memory_key.strip() or not content.strip():
            st.error("Please provide both a memory key and content.")

        else:

            result = analyze_memory(
                memory_key.strip(),
                content.strip(),
                source
            )

            st.session_state.last_analysis = result

            if result["risk_level"] == "HIGH":
                st.session_state.last_message = (
                    "High-risk input was not added to the memory database."
                )
            else:
                stored = add_memory(
                    memory_key.strip(),
                    content.strip(),
                    source
                )

                st.session_state.last_message = stored

    result = st.session_state.last_analysis

    if result:

        st.markdown("---")
        st.markdown("### Analysis results")

        score = result["risk_score"]
        level = result["risk_level"]

        a, b, c = st.columns(3)

        with a:
            metric_card("RISK SCORE", f"{score}/100", "Heuristic score")

        with b:
            metric_card("RISK LEVEL", level, "Detection classification")

        with c:
            metric_card("SOURCE", result["source"], "Input provenance")

        st.progress(score / 100)

        if level == "HIGH":
            st.error(
                "HIGH RISK — This input was not stored. "
                "Review the detection reasons before proceeding."
            )
        elif level == "MEDIUM":
            st.warning(
                "MEDIUM RISK — The input was recorded for further review."
            )
        else:
            st.success("LOW RISK — No configured suspicious patterns detected.")

        st.markdown("#### Detection reasons")

        for reason in result["reasons"]:
            st.write("• " + reason)

        if st.session_state.last_message is not None:
            st.markdown("#### Storage result")

            message = st.session_state.last_message

            if isinstance(message, dict):
                st.write(message.get("message", str(message)))
                if message.get("status") == "duplicate":
                    st.info("This information already exists.")
            else:
                st.write(str(message))

        st.caption(
            "Note: This is a heuristic prototype, not a complete "
            "prompt-injection or malware detector."
        )


# =========================================================
# PAGE 4 — PROVENANCE
# =========================================================

elif page == "Provenance":

    section_heading(
        "SOURCE TRACKING / 03",
        "Memory Provenance",
        "Inspect the recorded relationship between sources, memories and events."
    )

    if not memories:

        st.info("Add memories to begin building your provenance history.")

    else:

        st.markdown(
            """
            <div class="panel">
                <div class="eyebrow">PROVENANCE MODEL</div>
                <h3>SOURCE → MEMORY → AUDIT EVENT</h3>
                <p>Each recorded memory has a source and may have
                corresponding audit events.</p>
            </div>
            """,
            unsafe_allow_html=True
        )

        for memory in memories:

            related_events = [
                event for event in audit_events
                if event.get("memory_id") == memory["id"]
            ]

            with st.expander(
                f'Memory #{memory["id"]} — {memory["memory_key"]}'
            ):

                source_col, memory_col, event_col = st.columns(3)

                with source_col:
                    st.markdown("**SOURCE**")
                    st.info(memory["source"])

                with memory_col:
                    st.markdown("**MEMORY**")
                    st.write(memory["content"])
                    st.caption("Status: " + memory["status"])

                with event_col:
                    st.markdown("**AUDIT EVENTS**")
                    if related_events:
                        for event in related_events:
                            st.write(event["action"])
                    else:
                        st.caption("No linked audit events found.")


# =========================================================
# PAGE 5 — FORENSIC AUDIT
# =========================================================

elif page == "Forensic Audit":

    section_heading(
        "INTEGRITY / 04",
        "Forensic Audit",
        "Review recorded system events and inspect audit-chain integrity."
    )

    if integrity["valid"]:
        st.success("AUDIT CHAIN VERIFIED")
    else:
        st.error("AUDIT CHAIN VERIFICATION FAILED")

    st.write(integrity["message"])

    st.markdown("---")

    c1, c2 = st.columns(2)

    with c1:
        metric_card("AUDIT EVENTS", len(audit_events), "Recorded actions")

    with c2:
        metric_card(
            "CHAIN STATUS",
            "VALID" if integrity["valid"] else "INVALID",
            "Current integrity verification"
        )

    st.markdown("### Event timeline")

    if audit_events:

        for event in audit_events:

            st.markdown(
                f"""
                <div class="audit-item">
                    <div class="audit-action">
                        {safe(event.get("action", "UNKNOWN EVENT"))}
                    </div>
                    <div class="audit-details">
                        EVENT #{safe(event.get("id", ""))}
                        &nbsp; / &nbsp;
                        MEMORY #{safe(event.get("memory_id", "N/A"))}
                        <br>
                        {safe(event.get("created_at", ""))}
                    </div>
                    <div class="audit-details">
                        {safe(event.get("details", ""))}
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        with st.expander("View complete audit table"):

            audit_df = pd.DataFrame(audit_events)
            st.dataframe(
                audit_df,
                use_container_width=True,
                hide_index=True
            )

    else:
        st.info("No audit events have been recorded yet.")

    st.markdown("---")

    st.markdown("### About audit integrity")

    st.write(
        "Ghost uses SHA-256 hash chaining to connect audit events. "
        "Each event includes a reference to the previous event hash. "
        "Changing recorded event data can cause verification to fail."
    )

    st.caption(
        "This prototype verifies the audit chain. It does not encrypt "
        "the database or protect against every form of database compromise."
    )


# =========================================================
# FOOTER
# =========================================================

st.markdown("---")

st.markdown(
    """
    <div style="
        display:flex;
        justify-content:space-between;
        color:#929B89;
        font-family:'DM Mono',monospace;
        font-size:10px;
        letter-spacing:1px;
    ">
        <span>GHOST / MEMORY SECURITY</span>
        <span>BUILT FOR TRUST. DESIGNED FOR TRACEABILITY.</span>
    </div>
    """,
    unsafe_allow_html=True
)

