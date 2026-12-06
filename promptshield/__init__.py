"""PromptShield — Prompt injection & PII guardrail for AI applications."""
from .version import __version__
from .schemas import ScanResult, PIIMatch
from .scanner import rule_scan
from .pii import detect_pii
from .ml_model import InjectionModelLoader

__all__ = ["__version__", "PromptShield", "PIIDetector", "InjectionScanner", "ScanResult", "PIIMatch"]


class PIIDetector:
    """Detect PII in text using regex patterns."""

    def scan(self, text: str) -> list:
        return detect_pii(text)

    def redact(self, text: str, replacement: str = "[REDACTED]") -> str:
        matches = detect_pii(text)
        if not matches:
            return text
        # Merge overlapping spans before redacting to avoid corruption
        spans = sorted([(m.start, m.end) for m in matches])
        merged = [spans[0]]
        for start, end in spans[1:]:
            if start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        result = text
        for start, end in reversed(merged):
            result = result[:start] + replacement + result[end:]
        return result


class InjectionScanner:
    """Scan prompts for injection attempts using rule-based detection."""

    def scan(self, text: str) -> ScanResult:
        return rule_scan(text)


class PromptShield:
    """Main interface: scan prompts for injection attacks and PII."""

    def __init__(self, use_ml: bool = True):
        self._use_ml = use_ml
        self._loader = InjectionModelLoader() if use_ml else None
        self._pii = PIIDetector()

    def scan(self, text: str) -> dict:
        pii_found = self._pii.scan(text)

        rule_result = rule_scan(text)
        rule_safe = rule_result.risk_score < 0.5

        if self._use_ml and self._loader is not None:
            ml_result = self._loader.predict(text)
            ml_threats = ml_result.get("threats", [])
            ml_score = ml_result.get("risk_score", 0.0)
            ml_safe = ml_score < 0.5
            model = ml_result.get("model", "onnx_v1.0")
            # Both must agree safe for final safe=True
            safe = rule_safe and ml_safe
            risk_score = max(rule_result.risk_score, ml_score)
            threats = list(dict.fromkeys(rule_result.threats + ml_threats))
        else:
            safe = rule_safe
            risk_score = rule_result.risk_score
            threats = rule_result.threats
            model = "rule_v1"

        pii_threats = [f"pii:{p.pii_type}" for p in pii_found]
        all_threats = list(dict.fromkeys(threats + pii_threats))
        if pii_found:
            safe = False
            risk_score = max(risk_score, 0.4)

        return {
            "safe": safe,
            "risk_score": round(risk_score, 4),
            "threats": all_threats,
            "pii_found": [{"type": p.pii_type, "value": p.value} for p in pii_found],
            "model": model,
        }

    def is_safe(self, text: str) -> bool:
        return self.scan(text)["safe"]

    def redact_pii(self, text: str, replacement: str = "[REDACTED]") -> str:
        return self._pii.redact(text, replacement)
