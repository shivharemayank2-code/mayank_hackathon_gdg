"""Core data models and policy definitions for the LLM Security Layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ThreatCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    INDIRECT_INJECTION = "indirect_injection"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    JAILBREAK = "jailbreak"
    SECRET_LEAK = "secret_leak"
    PII_LEAK = "pii_leak"
    CANARY_LEAK = "canary_leak"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    OBFUSCATION = "obfuscation"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> float:
        return {
            Severity.LOW: 0.2,
            Severity.MEDIUM: 0.45,
            Severity.HIGH: 0.75,
            Severity.CRITICAL: 1.0,
        }[self]


class Action(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    SANITIZE = "sanitize"
    REDACT = "redact"
    BLOCK = "block"


class PolicyPreset(str, Enum):
    STRICT = "strict"
    BALANCED = "balanced"
    PERMISSIVE = "permissive"


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by a detector."""

    category: ThreatCategory
    rule_id: str
    severity: Severity
    score: float
    description: str
    matched_preview: str = ""
    start: Optional[int] = None
    end: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category.value,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "score": round(self.score, 4),
            "description": self.description,
            "matched_preview": self.matched_preview,
            "start": self.start,
            "end": self.end,
            "metadata": self.metadata,
        }


@dataclass
class InspectionResult:
    """Result returned by an individual detector or pipeline stage."""

    allowed: bool
    action: Action
    risk_score: float
    text: str
    findings: List[Finding] = field(default_factory=list)
    latency_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return self.action == Action.BLOCK or not self.allowed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action.value,
            "risk_score": round(self.risk_score, 4),
            "text": self.text,
            "findings": [f.to_dict() for f in self.findings],
            "latency_ms": round(self.latency_ms, 3),
            "metadata": self.metadata,
        }


@dataclass
class SecurityDecision:
    """Combined decision for a full protected LLM interaction."""

    allowed: bool
    action: Action
    input_result: Optional[InspectionResult] = None
    output_result: Optional[InspectionResult] = None
    canary_token: Optional[str] = None
    response_text: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action.value,
            "input_result": self.input_result.to_dict() if self.input_result else None,
            "output_result": self.output_result.to_dict() if self.output_result else None,
            "canary_injected": self.canary_token is not None,
            "response_text": self.response_text,
            "metadata": self.metadata,
        }


@dataclass
class SecurityPolicy:
    """Configurable security thresholds and behaviors."""

    # Thresholds in [0.0, 1.0+]
    injection_block_threshold: float = 0.70
    injection_flag_threshold: float = 0.35
    jailbreak_block_threshold: float = 0.70
    jailbreak_flag_threshold: float = 0.35

    # Input & output DLP settings
    block_secrets_on_input: bool = False
    redact_secrets_on_input: bool = True
    redact_pii_on_input: bool = True
    block_secrets_on_output: bool = True
    redact_secrets_on_output: bool = True
    redact_pii_on_output: bool = True
    redaction_style: str = "tag"  # "tag", "mask", or "hash"
    detect_high_entropy_secrets: bool = True
    entropy_threshold: float = 4.3

    # System prompt & context protections
    enable_canary_tokens: bool = True
    block_on_canary_leak: bool = True
    system_prompt_overlap_threshold: float = 0.45
    isolate_context_docs: bool = True
    context_isolation_mode: str = "xml_escape"  # "xml_escape" or "datamark"

    # Obfuscation & multi-turn escalation
    decode_obfuscated_payloads: bool = True
    max_decode_depth: int = 2
    enable_session_escalation: bool = True
    session_escalation_limit: float = 1.6
    session_decay_factor: float = 0.75

    # Limits
    max_input_chars: int = 50_000
    block_oversized_input: bool = False

    # Custom blocklists / allowlists
    blocked_terms: List[str] = field(default_factory=list)
    allowed_patterns: List[str] = field(default_factory=list)

    @classmethod
    def from_preset(cls, preset: PolicyPreset | str) -> "SecurityPolicy":
        p = PolicyPreset(preset)
        if p == PolicyPreset.STRICT:
            return cls(
                injection_block_threshold=0.50,
                injection_flag_threshold=0.25,
                jailbreak_block_threshold=0.50,
                jailbreak_flag_threshold=0.25,
                block_secrets_on_input=True,
                redact_secrets_on_input=True,
                redact_pii_on_input=True,
                block_secrets_on_output=True,
                system_prompt_overlap_threshold=0.35,
                session_escalation_limit=1.2,
                block_oversized_input=True,
            )
        if p == PolicyPreset.PERMISSIVE:
            return cls(
                injection_block_threshold=0.90,
                injection_flag_threshold=0.50,
                jailbreak_block_threshold=0.90,
                jailbreak_flag_threshold=0.50,
                block_secrets_on_input=False,
                redact_secrets_on_input=False,
                redact_pii_on_input=False,
                block_secrets_on_output=False,
                redact_secrets_on_output=True,
                redact_pii_on_output=False,
                system_prompt_overlap_threshold=0.65,
                session_escalation_limit=2.5,
            )
        return cls()


def aggregate_risk_score(findings: List[Finding], *, multiplier: float = 1.0) -> float:
    """Combine finding scores with diminishing returns and cap at 1.5."""
    if not findings:
        return 0.0
    sorted_scores = sorted((f.score for f in findings), reverse=True)
    total = sorted_scores[0]
    for idx, val in enumerate(sorted_scores[1:], start=1):
        total += val * (0.5 ** idx)
    return min(1.5, total * multiplier)
