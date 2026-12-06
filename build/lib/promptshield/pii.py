"""PII detection via regex patterns."""
import re
from .schemas import PIIMatch

PII_PATTERNS = {
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b"),
    "phone_us": re.compile(r"\b(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "api_key": re.compile(r"\b(?:sk-|pk_|api[-_]?key[:=\s]+)[A-Za-z0-9_\-]{16,}\b", re.I),
}


def detect_pii(text: str) -> list:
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
