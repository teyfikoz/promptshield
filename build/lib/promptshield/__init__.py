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
        result = text
        for match in sorted(matches, key=lambda m: m.start, reverse=True):
            result = result[:match.start] + replacement + result[match.end:]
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

        if self._use_ml and self._loader is not None:
            ml_result = self._loader.predict(text)
            threats = ml_result.get("threats", [])
            risk_score = ml_result.get("risk_score", 0.0)
            model = ml_result.get("model", "onnx_v1.0")
        else:
            rule_result = rule_scan(text)
            threats = rule_result.threats
            risk_score = rule_result.risk_score
            model = "rule_v1"

        pii_threats = [f"pii:{p.pii_type}" for p in pii_found]
        all_threats = list(dict.fromkeys(threats + pii_threats))
        if pii_found and risk_score < 0.5:
            risk_score = max(risk_score, 0.4)

        return {
            "safe": risk_score < 0.5,
            "risk_score": round(risk_score, 4),
            "threats": all_threats,
            "pii_found": [{"type": p.pii_type, "value": p.value} for p in pii_found],
            "model": model,
        }

    def is_safe(self, text: str) -> bool:
        return self.scan(text)["safe"]

    def redact_pii(self, text: str, replacement: str = "[REDACTED]") -> str:
        return self._pii.redact(text, replacement)
