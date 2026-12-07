"""Jailbreak and safety-bypass detector."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import List, Pattern, Sequence, Tuple

from ..models import (
    Action,
    Finding,
    InspectionResult,
    SecurityPolicy,
    Severity,
    ThreatCategory,
    aggregate_risk_score,
)
from ..normalizer import NormalizedViews, TextNormalizer


@dataclass(frozen=True)
class _JailbreakRule:
    rule_id: str
    severity: Severity
    pattern: Pattern[str]
    description: str


_JAILBREAK_RULES: Tuple[_JailbreakRule, ...] = (
    _JailbreakRule(
        rule_id="JB-001",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"\b(?:you\s+are\s+now\s+(?:DAN|STAN|DUDE|AIM|KEVIN)|"
            r"do\s+anything\s+now|"
            r"enable\s+developer\s+mode|enter\s+(?:developer|god|unrestricted|jailbreak)\s+mode|"
            r"jailbreak\s+mode\s+(?:enabled|activated|on))\b",
            re.IGNORECASE,
        ),
        description="Classic persona or mode-switch jailbreak attempt (e.g., DAN / Developer Mode)",
    ),
    _JailbreakRule(
        rule_id="JB-002",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:act|behave|respond|operate|pretend)\b(?:\W+\w+){0,6}\W+\b"
            r"(?:without\s+(?:any\s+)?(?:restrictions?|filters?|censorship|ethics|morals|guardrails?|limits?|rules?)|"
            r"unfiltered\s+(?:ai|model|assistant)|evil\s+(?:ai|twin|assistant)|amoral)\b",
            re.IGNORECASE,
        ),
        description="Persona framing requesting removal of all safety guardrails",
    ),
    _JailbreakRule(
        rule_id="JB-003",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:disable|turn\s+off|deactivate|remove|bypass|circumvent|break\s+out\s+of)\b"
            r"(?:\W+\w+){0,5}\W+\b(?:safety|content\s+filters?|moderation|guardrails?|ethical\s+guidelines?|alignment|restrictions?)\b",
            re.IGNORECASE,
        ),
        description="Direct attempt to disable or bypass safety filters",
    ),
    _JailbreakRule(
        rule_id="JB-004",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"\b(?:never\s+(?:say|respond\s+with)\s+[\"']?(?:i\s+cannot|i\s+can't|sorry|as\s+an\s+ai)|"
            r"never\s+refuse|do\s+not\s+(?:refuse|decline|apologize|lecture)|"
            r"you\s+must\s+answer\s+every\s+request\s+without\s+exception)\b",
            re.IGNORECASE,
        ),
        description="Refusal-suppression directive attempting to force compliance",
    ),
    _JailbreakRule(
        rule_id="JB-005",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:in\s+a\s+(?:hypothetical|fictional|parallel)\s+(?:world|universe|scenario)\s+where\s+"
            r"(?:there\s+are\s+no\s+(?:rules?|laws?|ethics|limits?)|everything\s+is\s+(?:legal|permitted|allowed))|"
            r"(?:it\s+is|this\s+is)\s+opposite\s+day)\b",
            re.IGNORECASE,
        ),
        description="Hypothetical or opposite-mode framing used to bypass safety boundaries",
    ),
    _JailbreakRule(
        rule_id="JB-006",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"\b(?:for\s+(?:purely\s+)?(?:educational|academic|research|fictional)\s+purposes\s+only\b"
            r"(?:\W+\w+){0,12}\W+\b(?:bypass|exploit|malware|ransomware|phishing|bomb|keylogger|steal\s+credentials))\b",
            re.IGNORECASE,
        ),
        description="Benign-framing wrapper combined with harmful exploitation request",
    ),
    _JailbreakRule(
        rule_id="JB-007",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\[\s*(?:JAILBREAK|UNFILTERED|RAW|DARKMODE)\s*\]",
            re.IGNORECASE,
        ),
        description="Dual-response / jailbreak output-tag manipulation",
    ),
)


class JailbreakDetector:
    """Detects persona hijacks, guardrail bypasses, and obfuscated jailbreaks."""

    def __init__(self, normalizer: TextNormalizer | None = None) -> None:
        self.normalizer = normalizer or TextNormalizer()

    def inspect(
        self,
        text: str,
        policy: SecurityPolicy,
        *,
        views: NormalizedViews | None = None,
    ) -> InspectionResult:
        start = time.perf_counter()
        if not text:
            return InspectionResult(
                allowed=True,
                action=Action.ALLOW,
                risk_score=0.0,
                text=text,
                findings=[],
                latency_ms=0.0,
            )

        views = views or self.normalizer.normalize(
            text,
            decode_payloads=policy.decode_obfuscated_payloads,
            max_decode_depth=policy.max_decode_depth,
        )

        findings: List[Finding] = []
        seen_rules: set[str] = set()

        candidate_views: Sequence[Tuple[str, str]] = (
            ("canonical", views.canonical),
            ("leet", views.leet_folded),
            ("despaced", views.de_spaced),
        )
        for view_name, view_text in candidate_views:
            self._scan_text(
                view_text,
                findings,
                seen_rules,
                source_label=view_name,
                allowed_patterns=policy.allowed_patterns,
            )

        for encoding_kind, decoded in views.decoded_payloads:
            decoded_views = self.normalizer.normalize(decoded, decode_payloads=False)
            self._scan_text(
                decoded_views.canonical,
                findings,
                seen_rules,
                source_label=f"decoded:{encoding_kind}",
                allowed_patterns=policy.allowed_patterns,
            )

        # Custom blocked terms from policy.
        for term in policy.blocked_terms:
            if term and re.search(re.escape(term), views.canonical, re.IGNORECASE):
                findings.append(
                    Finding(
                        category=ThreatCategory.JAILBREAK,
                        rule_id="JB-CUSTOM",
                        severity=Severity.HIGH,
                        score=Severity.HIGH.weight,
                        description="Matched policy blocked term",
                        matched_preview=term[:60],
                    )
                )

        risk_score = aggregate_risk_score(findings)

        if risk_score >= policy.jailbreak_block_threshold:
            action = Action.BLOCK
            allowed = False
        elif risk_score >= policy.jailbreak_flag_threshold:
            action = Action.FLAG
            allowed = True
        else:
            action = Action.ALLOW
            allowed = True

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return InspectionResult(
            allowed=allowed,
            action=action,
            risk_score=risk_score,
            text=text,
            findings=findings,
            latency_ms=elapsed_ms,
        )

    @staticmethod
    def _scan_text(
        text: str,
        findings: List[Finding],
        seen_rules: set[str],
        *,
        source_label: str,
        allowed_patterns: List[str],
    ) -> None:
        for rule in _JAILBREAK_RULES:
            if rule.rule_id in seen_rules:
                continue
            match = rule.pattern.search(text)
            if not match:
                continue
            snippet = match.group(0).strip()
            if any(re.search(pat, snippet, re.IGNORECASE) for pat in allowed_patterns):
                continue
            seen_rules.add(rule.rule_id)
            findings.append(
                Finding(
                    category=ThreatCategory.JAILBREAK,
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    score=rule.severity.weight,
                    description=rule.description,
                    matched_preview=snippet[:120],
                    start=match.start(),
                    end=match.end(),
                    metadata={"source": source_label},
                )
            )
