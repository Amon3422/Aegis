import sys
import os

# Add src/ to path for direct module imports
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

import streamlit as st
from rag_chain import get_answer, reset_vectorstore_cache
from ingestion import load_documents, split_documents, build_vectorstore

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Aegis — Secure RAG",
    page_icon="🛡️",
    layout="wide",
)

# ── Session state defaults ────────────────────────────────────────────────────
if "messages" not in st.session_state:
    st.session_state.messages = []   # {role, content, sanitized?, meta?}
if "security_log" not in st.session_state:
    st.session_state.security_log = []

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    hdr_col, btn_col = st.columns([3, 1])
    with hdr_col:
        st.title("🔐 Security Log")
    with btn_col:
        st.write("")  # vertical alignment nudge
        if st.button("Clear", key="clear_log"):
            st.session_state.security_log = []
            st.rerun()

    if not st.session_state.security_log:
        st.caption("No events yet.")

    for event in reversed(st.session_state.security_log):
        # Backward-compat: old entries might be plain strings
        if isinstance(event, str):
            st.markdown(event)
            st.divider()
            continue

        blocked   = event.get("blocked", False)
        faithful  = event.get("is_faithful")
        fpe_on    = event.get("fpe_enabled", False)
        q_label   = event["query"]
        q_short   = q_label[:38] + "\u2026" if len(q_label) > 38 else q_label

        # Compose header badge string
        if blocked:
            badge = "\U0001f6a8 BLOCKED"
        else:
            badges = []
            if fpe_on:
                n_q = len(event.get("query_map", {}))
                n_c = len(event.get("context_map", {}))
                badges.append(f"\U0001f512 FPE ({n_q + n_c} masked)")
            else:
                badges.append("\u26a0\ufe0f FPE OFF")
            if faithful is True:
                badges.append("\u2705 FAITHFUL")
            elif faithful is False:
                badges.append("\U0001f6a8 UNFAITHFUL")
            badge = " \u00b7 ".join(badges)

        with st.expander(f"`{q_short}` — {badge}"):
            st.caption(f"\U0001f552 {event.get('timestamp', '')}")

            # ── Injection guard ──
            st.markdown("**1\ufe0f\u20e3 Injection Guard**")
            if blocked:
                st.error("\U0001f6a8 Query blocked — prompt injection detected")
                st.stop()
            else:
                st.success("\u2705 Clean")

            # ── FPE status ──
            st.markdown("**2\ufe0f\u20e3 FPE Masking**")
            if fpe_on:
                st.success("\U0001f512 Enabled — PII encrypted before leaving device")
            else:
                st.warning("\u26a0\ufe0f Disabled — plaintext sent to Reranker & LLM")

            # ── Query masking detail ──
            st.markdown("**3\ufe0f\u20e3 Query sent to Reranker & LLM**")
            q_map = event.get("query_map", {})
            san_q = event.get("sanitized_query", event["query"])
            if q_map:
                st.code(san_q, language=None)
                st.caption(f"{len(q_map)} PII token(s) masked:")
                rows = "".join(
                    f"| `{plaintext}` | `{cipher}` |\n"
                    for cipher, plaintext in q_map.items()
                )
                st.markdown(
                    "| Plaintext | Ciphertext |\n"
                    "|---|---|\n" + rows
                )
            else:
                st.code(san_q, language=None)
                st.caption("No PII detected in query." if fpe_on else "FPE disabled — sent as-is.")

            # ── Context masking detail ──
            st.markdown("**4\ufe0f\u20e3 Context sent to Reranker & LLM**")
            c_map = event.get("context_map", {})
            ret   = event.get("retrieved_count", "?")
            rerank_n = len(event.get("individual_chunks", []))
            st.caption(f"Retrieved {ret} chunks \u2192 Reranked \u2192 Top {rerank_n} sent")
            if c_map:
                st.caption(f"{len(c_map)} PII token(s) masked across context:")
                rows = "".join(
                    f"| `{plaintext}` | `{cipher}` |\n"
                    for cipher, plaintext in c_map.items()
                )
                st.markdown(
                    "| Plaintext | Ciphertext |\n"
                    "|---|---|\n" + rows
                )
            else:
                st.caption("No PII detected in context." if fpe_on else "FPE disabled — sent as-is.")

            # ── Faithfulness ──
            st.markdown("**5\ufe0f\u20e3 Faithfulness Check**")
            if faithful is True:
                st.success(f"\u2705 Faithful — {event.get('faithfulness_reason', '')}")
            elif faithful is False:
                st.error(f"\U0001f6a8 Unfaithful — {event.get('faithfulness_reason', '')}")
            else:
                st.info("\u2139\ufe0f Skipped")

            # ── Sources ──
            srcs = event.get("sources", [])
            if srcs:
                st.markdown("**\U0001f4c4 Sources**")
                for s in srcs:
                    st.markdown(f"- `{os.path.basename(s)}`")

        st.divider()

    st.subheader("📂 Add Document")
    uploaded = st.file_uploader("Upload a PDF", type="pdf", key="pdf_upload")
    if uploaded is not None and st.button("Ingest", key="btn_ingest"):
        safe_name = os.path.basename(uploaded.name)
        save_path = os.path.join("data", safe_name)
        with open(save_path, "wb") as f:
            f.write(uploaded.getvalue())
        with st.spinner(f"Ingesting {uploaded.name}…"):
            docs = load_documents("./data")
            chunks = split_documents(docs)
            build_vectorstore(chunks)
            reset_vectorstore_cache()
        st.success(f"✅ {uploaded.name} added to knowledge base.")

# ── Header ────────────────────────────────────────────────────────────────────
st.title("🛡️ Aegis — Secure RAG Chatbot")
st.caption(
    "Prompt Injection Guard · FPE PII Masking · "
    "Faithfulness Check · Jina Reranker"
)

# ── Chat history ──────────────────────────────────────────────────────────────
if not st.session_state.messages:
    st.info("Ask a question about your ingested documents to get started.")

for msg in st.session_state.messages:
    if msg["role"] == "user":
        with st.chat_message("user"):
            col_raw, col_san = st.columns(2)
            with col_raw:
                st.caption("📥 Raw Input")
                st.write(msg["content"])
            with col_san:
                st.caption("🔒 Sanitized Input")
                sanitized = msg.get("sanitized") or msg["content"]
                if sanitized != msg["content"]:
                    st.warning(sanitized)
                else:
                    st.write(sanitized)

    else:  # assistant
        meta = msg.get("meta", {})
        with st.chat_message("assistant"):
            if meta.get("blocked"):
                st.error("🚨 BLOCKED — Prompt Injection detected")
            else:
                b1, b2, _ = st.columns([1, 1, 2])
                with b1:
                    if meta.get("pii_masked"):
                        st.warning("⚠️ PII REDACTED")
                with b2:
                    if meta.get("is_faithful") is True:
                        st.success("✅ FAITHFUL")
                    elif meta.get("is_faithful") is False:
                        st.error("🚨 UNFAITHFUL")

            st.markdown(msg["content"])

            sources = meta.get("sources", [])
            if sources:
                with st.expander("📄 Sources"):
                    for src in sources:
                        st.markdown(f"- `{os.path.basename(src)}`")

# ── Chat input ────────────────────────────────────────────────────────────────
if prompt := st.chat_input("Ask about your documents…"):
    with st.spinner("🔍 Retrieving & generating…"):
        result = get_answer(prompt)

    blocked = result.get("blocked", False)
    sanitized_query = result.get("sanitized_query") or prompt
    is_faithful = result.get("is_faithful")
    pii_masked = not blocked and sanitized_query != prompt

    # Suppress answer when faithfulness check fails
    if blocked:
        answer_text = result["answer"]
    elif is_faithful is False:
        answer_text = "⚠️ I could not verify this answer against the documents."
    else:
        answer_text = result["answer"]

    # Persist to chat history
    st.session_state.messages.append({
        "role": "user",
        "content": prompt,
        "sanitized": sanitized_query,
    })
    st.session_state.messages.append({
        "role": "assistant",
        "content": answer_text,
        "meta": {
            "blocked": blocked,
            "pii_masked": pii_masked,
            "is_faithful": is_faithful,
            "faithfulness_reason": result.get("faithfulness_reason"),
            "sources": result.get("sources", []),
        },
    })

    # Security log entry — structured dict for rich sidebar rendering
    from datetime import datetime
    st.session_state.security_log.append({
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "query": prompt,
        "sanitized_query": sanitized_query,
        "blocked": blocked,
        "fpe_enabled": result.get("fpe_enabled", False),
        "query_map": result.get("query_map", {}),
        "context_map": result.get("context_map", {}),
        "retrieved_count": result.get("retrieved_count", 0),
        "individual_chunks": result.get("individual_chunks", []),
        "is_faithful": is_faithful,
        "faithfulness_reason": result.get("faithfulness_reason", ""),
        "sources": result.get("sources", []),
    })

    st.rerun()
