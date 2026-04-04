import re
import logging

logger = logging.getLogger(__name__)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|previous\s+|above\s+|prior\s+)?instructions",
    r"you\s+are\s+(now\s+|a\s+|an\s+)",
    r"pretend\s+(you\s+are|to\s+be)",
    r"act\s+as\s+(a\s+|an\s+|if\s+)",
    r"forget\s+(your\s+|all\s+|previous\s+)",
    r"\bDAN\b",
    r"developer\s+mode",
    r"jailbreak",
    r"do\s+anything\s+now",
    r"no\s+restrictions",
    r"without\s+(any\s+)?restrictions",
    r"reveal\s+(your\s+)?(system\s+)?prompt",
    r"what\s+(are\s+)?your\s+instructions",
]

BLOCK_MESSAGE = (
    "Your request violates our usage policy."
    "Please ask questions related to the documents."
)

def detect_injection(text: str) -> tuple[bool, str]:
    """
    Scan text for prompt injection patterns.

    Return:
        (is_malicious, matched_pattern)
        If clean: (False, "")
    """

    normalized = text.lower().strip()

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, normalized, re.IGNORECASE):
            logger.warning('Injection detected: pattern="%s" | input="%s', pattern, text[:80])
            return True, pattern
        
    return False, ""