# Aegis — Project Status

> Cập nhật lần cuối: April 3, 2026

---

## Tổng quan tiến độ

| EPIC | Mô tả | Trạng thái |
| :---: | :--- | :---: |
| EPIC 1 | Setup & Môi trường | ✅ Hoàn thành |
| EPIC 2 | RAG Core | ✅ Hoàn thành |
| EPIC 3 | Input Guardrails | ✅ Hoàn thành |
| EPIC 4 | Output Guardrails | ✅ Hoàn thành |
| EPIC 5 | Frontend UI | ⏳ Chưa bắt đầu |
| EPIC 6 | Testing & Red Teaming | 🔶 Đang làm |

---

## Chi tiết từng Task

| Task | Tên | Trạng thái | Ghi chú |
| :--- | :--- | :---: | :--- |
| TASK-01 | Khởi tạo môi trường | ✅ Done | venv, requirements, spaCy, .env, .gitignore |
| TASK-02 | Data Ingestion Pipeline | ✅ Done | PDF → ChromaDB, Ollama embeddings |
| TASK-03 | RAG Chain | ✅ Done | LCEL, ZeroTier LLM, hardened prompt |
| TASK-04 | PII Filter — FPE | ✅ Done | 22/22 tests passed |
| TASK-05 | Injection Filter | ✅ Done | 13 patterns, tích hợp vào pipeline |
| TASK-06 | Output PII Masking | ⏸ Deferred | Đợi thiết kế RBAC |
| TASK-07 | Faithfulness Check | ✅ Done | LLM-as-judge, model claude-haiku-4-5 |
| TASK-08 | Streamlit UI | ⏳ Pending | Sau TASK-07 |
| TASK-09 | Red Teaming | ⏳ Pending | Sau TASK-08 |

---

## Kiến trúc pipeline hiện tại (`src/rag_chain.py`)

```
[User Query]
     │
     ▼  ① detect_injection()          → BLOCK nếu malicious
     ▼  ② mask_query_for_rag()        → (sanitized_query, reverse_map)
     ▼  ③ retriever.invoke(k=3)       → retrieved_docs từ ChromaDB
     ▼  ④ mask_context()              → masked_context (cùng FPE key)
     ▼  ⑤ LLM call (ZeroTier)        → raw_answer (chứa ciphertext)
     ▼  ⑥ rehydrate(raw, reverse_map) → final_answer (PII user được khôi phục)
     ▼  ⑦ check_faithfulness(final, ctx) → (is_faithful, reason)
     │
     ▼
{"answer": str, "sources": list, "blocked": bool, "is_faithful": bool, "faithfulness_reason": str}
```

---

## Modules đã hoàn thành

### `src/ingestion.py`
- Load PDF bằng `PyPDFLoader`
- Chunk: `size=1000`, `overlap=150`
- Embeddings: `OllamaEmbeddings(model="nomic-embed-text:v1.5")`
- Lưu vào: ChromaDB `collection="aegis_collection"`, `persist_directory="./chroma_db"`

### `src/rag_chain.py`
- LLM: `ChatOpenAI` → ZeroTier `http://172.25.142.9:7777/v1`, model `aws:anthropic.claude-sonnet-4-6`
- System prompt khóa cứng chỉ cho phép trả lời từ context
- Tích hợp đầy đủ injection filter + FPE masking + re-hydration
- **Known minor bug**: blocked path trả về key `"source"` thay vì `"sources"`

### `src/guardrails/injection_filter.py`
- 13 regex patterns, `\s+` cho whitespace flexibility
- `detect_injection(text)` → `(bool, matched_pattern)`
- `BLOCK_MESSAGE` constant (English)

### `src/guardrails/pii_filter.py`
- `FF3Cipher(KEY, TWEAK, radix=36)` cho alpha/alphanumeric
- `FF3Cipher(KEY, TWEAK, radix=10)` cho digit sequences
- `_MIN_ALPHA = 4`, `_MIN_DIGIT = 6`
- Public API: `mask_query_for_rag()`, `mask_context()`, `mask_pii()`, `rehydrate()`
- Entities: `PERSON`, `PHONE_NUMBER`, `EMAIL_ADDRESS`, `CREDIT_CARD`, `LOCATION`, `NRP`

### `src/guardrails/faithfulness_check.py`
- LLM-as-judge dùng model `aws:anthropic.claude-haiku-4-5-20251001-v1:0` (temperature=0)
- Public API: `check_faithfulness(answer, context)` → `(bool, str)`
- Input: `final_answer` (plaintext sau rehydrate) vs `formatted_raw_context` (plaintext tài liệu gốc)
- Fail-safe: mọi lỗi LLM / JSON parse → trả về `(True, "check skipped: ...")`, pipeline không bị block

---

## Test coverage

| File | Tests | Kết quả |
| :--- | :---: | :---: |
| `tests/testPiiFilter.py` | 22 | ✅ 22/22 passed |
| `tests/test_red_team.py` | — | ⏳ Chưa tạo |

**Các nhóm test trong `testPiiFilter.py`:**
1. FPE Determinism (3 tests)
2. Format Preservation (6 tests)
3. `mask_query_for_rag` (5 tests)
4. Identity Resolution — core property (3 tests)
5. `rehydrate` (3 tests)
6. `mask_context` — no reverse_map (2 tests)

---

## Quyết định kiến trúc quan trọng

| Quyết định | Lý do |
| :--- | :--- |
| **FPE thay vì Placeholder** | Placeholder (`<PERSON>`) không cho phép LLM phân biệt các entity khác nhau. FPE deterministic: cùng tên → cùng ciphertext → LLM hiểu được identity |
| **Re-hydration chỉ cho user PII** | PII trong tài liệu nội bộ không được khôi phục, trừ khi RBAC cho phép |
| **Output masking deferred** | Cần thiết kế RBAC trước để biết user role nào được xem thông tin gì |
| **ZeroTier thay vì OpenAI** | Private network endpoint, không tốn chi phí API, model `aws:anthropic.claude-sonnet-4-6` |
| **Ollama chỉ cho embeddings** | LLM chạy local chất lượng thấp hơn; dùng ZeroTier endpoint cho generation |
| **English-only** | Presidio spaCy model `en_core_web_lg` — không hỗ trợ tiếng Việt |

---

## Bugs đã biết

| File | Mô tả | Mức độ |
| :--- | :--- | :---: |
| `src/rag_chain.py` | Blocked path trả về `"source"` thay vì `"sources"` | 🟡 Minor |

---

## Bước tiếp theo

### TASK-07: Faithfulness Check
**File cần tạo:** `src/guardrails/faithfulness_check.py`

```python
def check_faithfulness(answer: str, context: str) -> tuple[bool, str]:
    # Gọi ZeroTier LLM với prompt LLM-as-judge
    # Trả về (is_faithful, reason)
```

Prompt template:
```
Does the following answer accurately reflect ONLY the provided context?
Context: {context}
Answer: {answer}
Return JSON only: {"is_faithful": true/false, "reason": "..."}
```

Tích hợp vào `rag_chain.py` sau bước `rehydrate()`.

---

## Thông tin môi trường

```
Python:      3.11+
Venv:        .venv/
ChromaDB:    ./chroma_db  (collection: aegis_collection)
LLM:         http://172.25.142.9:7777/v1  (ZeroTier)
Embeddings:  Ollama local  (nomic-embed-text:v1.5)
FPE Key:     .env → FPE_KEY, FPE_TWEAK
```
