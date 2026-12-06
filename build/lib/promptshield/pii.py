"""PII detection via regex patterns."""
import re
from .schemas import PIIMatch

PII_PATTERNS = {
    # Fixed: removed stray [A-Z|a-z] character class (| is literal inside [])
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    # Fixed: use (?<!\w) lookbehind so +1-( prefixes are captured
    "phone_us": re.compile(r"(?<!\w)(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    # Fixed: also match spaced/dashed 16-digit formats (4111 1111 1111 1111 or 4111-1111-…)
    "credit_card": re.compile(
        r"\b(?:"
        r"(?:4[0-9]{12}(?:[0-9]{3})?)"          # Visa
        r"|(?:5[1-5][0-9]{14})"                  # MC
        r"|(?:3[47][0-9]{13})"                   # Amex
        r"|(?:6(?:011|5[0-9]{2})[0-9]{12})"     # Discover
        r"|(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4})"  # generic spaced/dashed
        r")\b"
    ),
    # Fixed: validate each octet is 0-255 to prevent 999.999.999.999 false positives
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "api_key": re.compile(r"\b(?:sk-|pk_|api[-_]?key[:=\s]+)[A-Za-z0-9_\-]{16,}\b", re.I),
}


def detect_pii(text: str) -> list:
    if text is None:
        return []
    matches = []
    for pii_type, pattern in PII_PATTERNS.items():
        for m in pattern.finditer(text):
            matches.append(PIIMatch(
                pii_type=pii_type,
                value=m.group()[:20] + "..." if len(m.group()) > 20 else m.group(),
                start=m.start(),
                end=m.end(),
            ))
    return matches
