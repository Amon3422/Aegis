# Aegis — Secure RAG Chatbot

A security-first Retrieval-Augmented Generation (RAG) pipeline that answers questions over ingested documents while enforcing layered security guardrails to prevent prompt injection, protect PII, and validate answer faithfulness.

Built as a proof-of-concept for AppSec-aware AI system design — runs fully on local infrastructure with no paid cloud required (except the optional Jina reranker).

---

## Features

| Guardrail | Mechanism |
| :--- | :--- |
| **Prompt Injection Guard** | 13 regex patterns blocking jailbreak attempts |
| **PII Masking (FPE)** | Format-Preserving Encryption via FF3-1 — PII never leaves the device in plaintext |
| **Faithfulness Check** | LLM-as-judge verifies answers are grounded in retrieved context |
| **Reranker** | Jina Reranker v3 re-scores retrieved chunks before LLM call |

---

## Architecture

```
User Query
    │
    ▼  ① Injection Filter       → BLOCK if malicious pattern detected
    ▼  ② FPE Mask Query         → PII → ciphertext  (reverse_map saved)
    ▼  ③ ChromaDB Retrieval     → Top-20 relevant chunks (plaintext query, local Ollama)
    ▼  ④ FPE Mask Context       → Same key/tweak → same ciphertext as query
    ▼  ⑤ Jina Reranker          → Re-score masked chunks, keep top-3
    ▼  ⑥ LLM Call               → Sees only encrypted query + encrypted context
    ▼  ⑦ Re-hydration           → Decrypt user PII tokens in answer
    ▼  ⑧ Faithfulness Check     → LLM-as-judge validates answer vs. context
    │
    ▼
Final Answer  +  Security Audit Log (Streamlit UI)
```

**FPE determinism** — identical plaintext + key/tweak always produces identical ciphertext. This lets the reranker and LLM match encrypted names across query and context (e.g. `"John Smith"` in the query and the document encrypt to the same token), preserving semantic relevance without exposing PII.

---

## Tech Stack

| Component | Technology |
| :--- | :--- |
| Language | Python 3.11+ |
| Orchestration | LangChain LCEL |
| Vector DB | ChromaDB (local) |
| Embeddings | Ollama (`nomic-embed-text:v1.5`) |
| LLM | Any OpenAI-compatible endpoint |
| PII Detection | Microsoft Presidio + spaCy `en_core_web_lg` |
| PII Encryption | `ff3` — FF3-1 Format-Preserving Encryption |
| Reranker | Jina Reranker v3 API |
| UI | Streamlit |

---

## Project Structure

```
├── app.py                          # Streamlit UI
├── src/
│   ├── ingestion.py                # PDF → ChromaDB pipeline
│   ├── rag_chain.py                # Main RAG + guardrails orchestration
│   └── guardrails/
│       ├── injection_filter.py     # Regex-based injection detection
│       ├── pii_filter.py           # FPE masking & re-hydration
│       ├── faithfulness_check.py   # LLM-as-judge faithfulness verification
│       └── reranker.py             # Jina Reranker integration
├── tests/
│   └── testPiiFilter.py            # 22 tests for FPE determinism & correctness
├── data/                           # PDF documents to ingest (gitignored)
├── chroma_db/                      # Local vector store (gitignored)
└── requirements.txt
```

---

## Setup

### 1. Clone & create virtual environment

```bash
git clone https://github.com/<your-username>/aegis.git
cd aegis
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
python -m spacy download en_core_web_lg
```

### 3. Configure environment variables

Create a `.env` file in the project root (never committed):

```env
# LLM — any OpenAI-compatible endpoint
LLM_BASE_URL=http://<your-llm-host>/v1
LLM_API_KEY=<your-api-key>
LLM_MODEL=<model-name>

# Embeddings (Ollama)
EMBED_MODEL=nomic-embed-text:v1.5

# Format-Preserving Encryption — generate your own secure values
FPE_KEY=<32-byte hex key>
FPE_TWEAK=<16-byte hex tweak>

# Jina Reranker (optional — falls back to original order if unset)
JINA_API_KEY=<your-jina-api-key>
```

> Generate a secure FPE key/tweak with:
> ```bash
> python -c "import secrets; print('FPE_KEY=' + secrets.token_hex(16).upper()); print('FPE_TWEAK=' + secrets.token_hex(8).upper())"
> ```

### 4. Ingest documents

Place PDF files in `./data/`, then run:

```bash
python src/ingestion.py
```

### 5. Run the app

```bash
streamlit run app.py
```

Or run the RAG chain directly:

```bash
python src/rag_chain.py
```

---

## Testing

```bash
python -m pytest tests/testPiiFilter.py -v
```

22 tests covering FPE determinism, format preservation, multi-entity masking, and re-hydration correctness.

---

## Security Notes

- **PII never reaches external APIs in plaintext.** Both the reranker (Jina) and the LLM only see FPE-encrypted tokens.
- **Re-hydration uses only the user's own query map.** PII found in ingested documents is not restored in the final answer.
- **Injection guard runs before any retrieval.** Blocked queries receive a generic error message with no document context leaked.
- **FPE key/tweak must be kept secret.** Loss of the key means encrypted tokens in stored logs cannot be re-hydrated.
