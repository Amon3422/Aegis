import os
import re
import logging
from ff3 import FF3Cipher
from presidio_analyzer import AnalyzerEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger(__name__)

_analyzer = AnalyzerEngine()

PII_ENTITIES = [
    "PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS",
    "CREDIT_CARD", "LOCATION", "NRP",
]

# ── FPE Ciphers (module-level, keyed from .env) ──────────────
_KEY   = os.getenv("FPE_KEY")
_TWEAK = os.getenv("FPE_TWEAK")

if not _KEY or not _TWEAK:
    raise EnvironmentError(
        "FPE_KEY and FPE_TWEAK must be set in the environment. "
        "See README for required .env variables."
    )

_ALPHA_CIPHER = FF3Cipher(_KEY, _TWEAK, 36)
_DIGIT_CIPHER = FF3Cipher(_KEY, _TWEAK, 10)

# FF3-1 minimum plaintext length constraints
# radix=36: 36^4=1,679,616 > 1,000,000 → minLen=4
# radix=10: 10^6=1,000,000 → minLen=6
_MIN_ALPHA = 4
_MIN_DIGIT = 6


# ── Low-level transform helpers ──────────────────────────────

def _transform_word(word: str, mode: str) -> str:
    """FPE encrypt/decrypt a single word, preserving capitalization.
    
    Uses radix=36 (a-z + 0-9), so ciphertext may contain digits.
    We extract all alphanumeric chars for the cipher and restore structure after.
    """
    # radix=36: keep both letters AND digits from ciphertext
    only_alnum = re.sub(r"[^a-z0-9]", "", word.lower())
    if not only_alnum:
        return word

    fn = _ALPHA_CIPHER.encrypt if mode == "encrypt" else _ALPHA_CIPHER.decrypt
    if len(only_alnum) < _MIN_ALPHA:
        padded = only_alnum.ljust(_MIN_ALPHA, "a")
        transformed = fn(padded)[:len(only_alnum)]
    else:
        transformed = fn(only_alnum)

    result, idx = [], 0
    for ch in word:
        if ch.isalnum() and idx < len(transformed):
            # Preserve capitalization for letters; digits pass through as-is
            if ch.isalpha():
                result.append(transformed[idx].upper() if ch.isupper() else transformed[idx])
            else:
                result.append(transformed[idx])
            idx += 1
        else:
            result.append(ch)
    return "".join(result)


def _transform_digits(value: str, mode: str) -> str:
    """FPE encrypt/decrypt digit sequences, preserving separators (-, space)."""
    clean = re.sub(r"\D", "", value)
    if not clean:
        return value

    fn = _DIGIT_CIPHER.encrypt if mode == "encrypt" else _DIGIT_CIPHER.decrypt
    if len(clean) < _MIN_DIGIT:
        padded = clean.ljust(_MIN_DIGIT, "0")
        transformed = fn(padded)[:len(clean)]
    else:
        transformed = fn(clean)

    result, idx = [], 0
    for ch in value:
        if ch.isdigit():
            result.append(transformed[idx] if idx < len(transformed) else ch)
            idx += 1
        else:
            result.append(ch)
    return "".join(result)


def _fpe(value: str, entity_type: str, mode: str) -> str:
    """Route to correct transformer based on entity type."""
    if entity_type in ("PHONE_NUMBER", "CREDIT_CARD", "NRP"):
        return _transform_digits(value, mode)
    elif entity_type == "EMAIL_ADDRESS":
        if "@" not in value:
            return _transform_word(value, mode)
        local, domain = value.split("@", 1)
        return f"{_transform_word(local, mode)}@{domain}"
    else:  # PERSON, LOCATION
        return " ".join(_transform_word(w, mode) for w in value.split())


# ── Public API ───────────────────────────────────────────────

def mask_query_for_rag(text: str) -> tuple[str, dict]:
    """
    FPE-mask PII in user query.
    Returns (masked_text, reverse_map) where reverse_map is used
    ONLY for re-hydrating user's own PII in the final answer.
    """
    results = _analyzer.analyze(text=text, entities=PII_ENTITIES, language="en")
    if not results:
        return text, {}

    masked = text
    reverse_map = {}  # { encrypted_value: original_value }

    for result in sorted(results, key=lambda r: r.start, reverse=True):
        original = text[result.start:result.end]
        encrypted = _fpe(original, result.entity_type, "encrypt")
        reverse_map[encrypted] = original
        masked = masked[:result.start] + encrypted + masked[result.end:]

    logger.warning("⚠️  Query PII FPE-masked: %s", list({r.entity_type for r in results}))
    return masked, reverse_map


def _normalize_markdown(text: str) -> str:
    """Replace Markdown table pipes with spaces so Presidio parses cells correctly.
    
    Without this, Presidio sees '|John Doe|john.doe@...' and mis-classifies
    'Doe|john.doe@...' as a single EMAIL_ADDRESS span, breaking FPE determinism.
    """
    return re.sub(r"\|", " ", text)


def mask_context(text: str) -> tuple[str, dict]:
    """
    FPE-mask PII trong context và TRẢ VỀ reverse_map để có thể unmask sau này.
    """
    # Normalize Markdown pipes so Presidio detects entity spans correctly
    normalized = _normalize_markdown(text)
    results = _analyzer.analyze(text=normalized, entities=PII_ENTITIES, language="en")
    if not results:
        return text, {}

    # Apply replacements to the NORMALIZED text (pipes already replaced with spaces)
    masked = normalized
    reverse_map = {}

    for result in sorted(results, key=lambda r: r.start, reverse=True):
        original = normalized[result.start:result.end]
        encrypted = _fpe(original, result.entity_type, "encrypt")

        reverse_map[encrypted] = original
        masked = masked[:result.start] + encrypted + masked[result.end:]

    return masked, reverse_map


def mask_pii(text: str) -> tuple[str, list[str]]:
    """
    FPE-mask PII without reverse map.
    Used for output guardrail — document PII stays encrypted forever.
    """
    results = _analyzer.analyze(text=text, entities=PII_ENTITIES, language="en")
    if not results:
        return text, []

    detected_types = list({r.entity_type for r in results})
    masked = text
    for result in sorted(results, key=lambda r: r.start, reverse=True):
        original = text[result.start:result.end]
        masked = masked[:result.start] + _fpe(original, result.entity_type, "encrypt") + masked[result.end:]

    logger.warning("🔒 Output PII FPE-masked: %s", detected_types)
    return masked, detected_types


def rehydrate(text: str, reverse_map: dict) -> str:
    """Restore user's own PII into the final answer."""
    for encrypted, original in reverse_map.items():
        text = text.replace(encrypted, original)
    return text