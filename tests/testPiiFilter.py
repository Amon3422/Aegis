import sys
import os
sys.path.insert(0, "./src")

from guardrails.pii_filter import (
    mask_query_for_rag,
    mask_context,
    rehydrate,
    _fpe,
)

PASS = "✅ PASS"
FAIL = "❌ FAIL"

def check(label: str, condition: bool):
    print(f"  {PASS if condition else FAIL}  {label}")
    return condition

results = []

# ──────────────────────────────────────────────
print("\n=== TEST 1: FPE Determinism ===")
# Cùng input → cùng output mọi lần (core property của FPE)
enc1 = _fpe("John Smith", "PERSON", "encrypt")
enc2 = _fpe("John Smith", "PERSON", "encrypt")
results.append(check("Same input produces same ciphertext", enc1 == enc2))

# Decrypt(Encrypt(x)) == x
dec = _fpe(enc1, "PERSON", "decrypt")
results.append(check("Decrypt(Encrypt(x)) == x", dec == "John Smith"))

# Khác input → khác output
enc_smith = _fpe("John Smith", "PERSON", "encrypt")
enc_doe   = _fpe("John Doe",   "PERSON", "encrypt")
results.append(check("Different inputs produce different ciphertexts", enc_smith != enc_doe))

# ──────────────────────────────────────────────
print("\n=== TEST 2: Format Preservation ===")
# radix=36 → ciphertext có thể chứa cả digits và letters (a-z0-9)
enc_name = _fpe("Alice Johnson", "PERSON", "encrypt")
results.append(check("PERSON: only alphanumeric + spaces (radix=36)",
    all(c.isalnum() or c.isspace() for c in enc_name)))
results.append(check("PERSON: encrypted differs from original",
    enc_name != "Alice Johnson"))

# Email: giữ nguyên @domain
enc_email = _fpe("alice@example.com", "EMAIL_ADDRESS", "encrypt")
results.append(check("EMAIL: @domain part unchanged",
    enc_email.endswith("@example.com")))
results.append(check("EMAIL: local part is encrypted",
    enc_email.split("@")[0] != "alice"))

# Phone: chỉ digit thay đổi, dấu - giữ nguyên
enc_phone = _fpe("+1-202-555-0147", "PHONE_NUMBER", "encrypt")
results.append(check("PHONE: separators preserved",
    enc_phone[0] == "+" and enc_phone[2] == "-"))
results.append(check("PHONE: digits are changed",
    enc_phone != "+1-202-555-0147"))

# ──────────────────────────────────────────────
print("\n=== TEST 3: mask_query_for_rag ===")
query = "What is John Smith's salary? Contact him at john@example.com"
masked_q, reverse_map = mask_query_for_rag(query)

results.append(check("Original PII not in masked query",
    "John Smith" not in masked_q and "john@example.com" not in masked_q))
results.append(check("reverse_map is not empty",
    len(reverse_map) > 0))
results.append(check("reverse_map contains original values",
    "John Smith" in reverse_map.values() or "john@example.com" in reverse_map.values()))

# No PII input → empty reverse_map
masked_clean, rm_clean = mask_query_for_rag("What are the working hours?")
results.append(check("Clean query: text unchanged", masked_clean == "What are the working hours?"))
results.append(check("Clean query: reverse_map empty", rm_clean == {}))

# ──────────────────────────────────────────────
print("\n=== TEST 4: Identity Resolution (Core Property) ===")
# "John Smith" trong query và context phải cho ra CÙNG token
# Dùng câu không có possessive để Presidio detect cùng span "John Smith"
query2 = "Find the contract for John Smith"
masked_q2, reverse_map2 = mask_query_for_rag(query2)

context = "John Smith signed a 2-year contract on 2025-01-01."
masked_ctx, _ = mask_context(context)

# Tìm token của "John Smith" — dùng substring check vì Presidio có thể thêm possessive
smith_token_in_query = None
for encrypted, original in reverse_map2.items():
    if "John Smith" in original:
        smith_token_in_query = encrypted
        break

results.append(check("'John Smith' token found in reverse_map",
    smith_token_in_query is not None))
results.append(check("Same 'John Smith' token appears in masked context",
    smith_token_in_query is not None and smith_token_in_query in masked_ctx))
results.append(check("'John Smith' not in masked context",
    "John Smith" not in masked_ctx))

# ──────────────────────────────────────────────
print("\n=== TEST 5: rehydrate ===")
# Simulate LLM output chứa encrypted tokens
simulated_llm_output = f"The contract for {smith_token_in_query} is valid." if smith_token_in_query else ""
if smith_token_in_query:
    hydrated = rehydrate(simulated_llm_output, reverse_map2)
    results.append(check("Re-hydration restores user PII",
        "John Smith" in hydrated))
    results.append(check("Re-hydration removes encrypted token",
        smith_token_in_query not in hydrated))
else:
    results.append(check("Re-hydration test skipped (token not found)", False))

# Random token không nằm trong reverse_map → không bị thay
unrelated = rehydrate("The answer is Xyzabc Pqrdef.", {})
results.append(check("rehydrate with empty map: text unchanged",
    unrelated == "The answer is Xyzabc Pqrdef."))

# ──────────────────────────────────────────────
print("\n=== TEST 6: mask_context — no reverse_map ===")
# mask_context không trả về reverse_map → document PII không thể re-hydrate
ctx2 = "Employee Jane Doe earns $8000. Internal email: hr@company.com"
masked_ctx2, _ctx2_map = mask_context(ctx2)
results.append(check("Document PERSON not in masked context",
    "Jane Doe" not in masked_ctx2))
results.append(check("Document EMAIL local part encrypted",
    "hr" not in masked_ctx2.split("@")[0]))

# ──────────────────────────────────────────────
print("\n=== SUMMARY ===")
total  = len(results)
passed = sum(results)
print(f"  {passed}/{total} tests passed")
if passed == total:
    print("  🎉 All tests passed — PII FPE filter is working correctly")
else:
    print(f"  ⚠️  {total - passed} test(s) failed — review output above")