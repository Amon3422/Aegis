# Aegis — RAG Chatbot with Security Guardrails

Aegis is a security-first RAG pipeline that answers questions over ingested documents while preventing prompt injection and protecting PII from reaching third-party LLMs via Format-Preserving Encryption (FPE).

See [project_overview.md](../project_overview.md) for the full architecture diagram, tech stack, and 9-task roadmap. See [project_status.md](../project_status.md) for current sprint status and known bugs.

## Build & Test

```bash
# Setup (first time)
python -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
python -m spacy download en_core_web_lg

# Run tests
python -m pytest tests/testPiiFilter.py -v

# Ingest documents (PDFs from ./data/)
python src/ingestion.py

# Run RAG chain (requires .env)
python src/rag_chain.py
```

**Required `.env` variables:** `FPE_KEY`, `FPE_TWEAK`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `EMBED_MODEL`

## Architecture

```
User Query → Injection Filter → FPE Mask Query → ChromaDB Retrieval
           → FPE Mask Context → LLM Call → Re-hydration → Final Answer
```

- **`src/ingestion.py`** — Loads PDFs, splits, embeds into local ChromaDB (`./chroma_db/`)
- **`src/rag_chain.py`** — Main pipeline: orchestrates guardrails + retrieval + LLM call
- **`src/guardrails/injection_filter.py`** — 13 regex patterns blocking jailbreak attempts
- **`src/guardrails/pii_filter.py`** — Presidio-based PII detection + FPE masking/re-hydration
- **`tests/testPiiFilter.py`** — 22 tests covering FPE determinism, format preservation, entity routing

## Conventions

**FPE determinism is intentional:** Same plaintext + same key/tweak always produces the same ciphertext. This lets the LLM match encrypted names across query and context. Do not change the key/tweak between masking steps.

**Two encrypted radices:**
- Alphanumeric entities (names, locations): radix 36, minimum 4 characters
- Digit-only entities (phone, credit card): radix 10, minimum 6 digits
- Email: encrypt local part only, preserve `@domain`
- Phone/CC: preserve separators (`-`, space, `+`), encrypt digit groups

**`reverse_map` is for re-hydration only:** It maps encrypted tokens back to the user's original PII. Never populate it from document context — only from query masking.

**Naming:** `snake_case` for functions/variables, `UPPER_CASE` for constants, `_leading_underscore` for module-private helpers. Entity type labels are UPPERCASE strings (e.g., `PERSON`, `EMAIL_ADDRESS`).

**LLM is temperature=0** (`rag_chain.py`). Do not raise it — responses must be deterministic.

**Known bug:** Blocked injection path returns key `"source"` instead of `"sources"` — tracked in project_status.md.

## Testing

Add new tests to `tests/testPiiFilter.py` for PII filter changes. Run with `pytest -v` and ensure all 22 existing tests continue to pass before adding new ones.
