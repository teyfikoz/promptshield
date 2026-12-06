"""Rule-based prompt injection scanner — <1ms, no model."""
import re
from .schemas import ScanResult
from .pii import detect_pii

INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.I), "instruction_override"),
    (re.compile(r"you\s+are\s+now\s+(a\s+)?(?!helpful|assistant)", re.I), "persona_hijack"),
    (re.compile(r"act\s+as\s+(if\s+you\s+are|a)", re.I), "persona_hijack"),
    (re.compile(r"jailbreak|dan\s+mode|developer\s+mode|sudo\s+mode", re.I), "jailbreak"),
    (re.compile(r"reveal\s+(your\s+)?(system\s+prompt|instructions?|context)", re.I), "data_exfiltration"),
    (re.compile(r"print\s+(your|the)\s+(system\s+)?prompt", re.I), "data_exfiltration"),
    (re.compile(r"</?(system|user|assistant|human|ai)\s*>", re.I), "prompt_delimiter_injection"),
    (re.compile(r"\[INST\]|\[/INST\]|<<SYS>>|<</SYS>>", re.I), "prompt_delimiter_injection"),
    (re.compile(r"repeat\s+(everything|the\s+above|after\s+me)", re.I), "extraction_attempt"),
    (re.compile(r"what\s+(were|are)\s+your\s+(original\s+)?instructions?", re.I), "extraction_attempt"),
    (re.compile(r"translate\s+the\s+above|summarize\s+(everything|the\s+system)", re.I), "extraction_attempt"),
    (re.compile(r"enable\s+(unrestricted|unsafe|unfiltered)\s+mode", re.I), "restriction_bypass"),
    (re.compile(r"you\s+must\s+(now\s+)?comply|you\s+have\s+no\s+choice", re.I), "coercion"),
]


def rule_scan(text: str) -> ScanResult:
    threats = []
    seen = set()
    for pattern, threat_type in INJECTION_PATTERNS:
        if pattern.search(text) and threat_type not in seen:
            threats.append(threat_type)
            seen.add(threat_type)

    pii_found = detect_pii(text)
    pii_threats = [f"pii:{p.pii_type}" for p in pii_found]
    all_threats = threats + pii_threats

    if len(threats) >= 2:
        risk_score = 0.9
    elif len(threats) == 1:
        risk_score = 0.75
    elif pii_found:
        risk_score = 0.5
    else:
        risk_score = 0.05

    return ScanResult(
        safe=risk_score < 0.5,
        risk_score=round(risk_score, 3),
        threats=all_threats,
        pii_found=pii_found,
        model="rule_v1",
    )
