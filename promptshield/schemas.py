from dataclasses import dataclass, field
from typing import List


@dataclass
class PIIMatch:
    pii_type: str
    value: str
    start: int
    end: int


@dataclass
class ScanResult:
    safe: bool
    risk_score: float
    threats: List[str]
    pii_found: List[PIIMatch]
    model: str = "rule"
