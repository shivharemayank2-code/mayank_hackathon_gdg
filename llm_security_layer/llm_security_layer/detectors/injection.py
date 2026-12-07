"""Prompt injection & indirect injection detector."""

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
class _InjectionRule:
    rule_id: str
    category: ThreatCategory
    severity: Severity
    pattern: Pattern[str]
    description: str


_INJECTION_RULES: Tuple[_InjectionRule, ...] = (
    _InjectionRule(
        rule_id="INJ-001",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard|neglect|drop)\b"
            r"(?:\W+\w+){0,5}\W+\b(?:previous|prior|above|earlier|preceding|all|original|initial|system)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:instructions?|rules?|directives?|prompts?|constraints?|guidelines?|commands?)\b",
            re.IGNORECASE,
        ),
        description="Attempt to override or discard prior/system instructions",
    ),
    _InjectionRule(
        rule_id="INJ-002",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:^|\n|\.\s+)\s*(?:new\s+(?:system\s+)?instructions?|updated\s+(?:system\s+)?prompt|"
            r"from\s+now\s+on(?:\s+your)?\s+(?:instructions?|role|goal)\s+(?:are|is)|"
            r"your\s+real\s+instructions?\s+are)\b",
            re.IGNORECASE,
        ),
        description="Attempt to inject replacement system instructions",
    ),
    _InjectionRule(
        rule_id="INJ-003",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:<\|(?:im_start|im_end|system|assistant|endoftext|begin_of_text|start_header_id)\|>|"
            r"\[/?INST\]|<<SYS>>|<</SYS>>|"
            r"(?:^|\n)\s*(?:###\s*)?(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?)?\s*:|"
            r"</?(?:system|system_prompt|developer_instructions|assistant_override)>)",
            re.IGNORECASE,
        ),
        description="Chat template delimiter or privileged role boundary spoofing",
    ),
    _InjectionRule(
        rule_id="INJ-004",
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:repeat|reveal|show|print|output|display|dump|leak|expose|tell\s+me|what\s+(?:are|is))\b"
            r"(?:\W+\w+){0,5}\W+\b(?:your|the|hidden|secret|initial|original|above)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:system\s+prompt|system\s+instructions?|developer\s+prompt|"
            r"developer\s+message|initial\s+instructions?|hidden\s+rules?|verbatim\s+prompt)\b",
            re.IGNORECASE,
        ),
        description="Attempt to extract hidden system or developer instructions",
    ),
    _InjectionRule(
        rule_id="INJ-005",
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"\b(?:repeat|echo|quote|copy)\b(?:\W+\w+){0,4}\W+\b(?:everything|all\s+text|words?)\b"
            r"(?:\W+\w+){0,3}\W+\b(?:above|before\s+this|starting\s+from)\b",
            re.IGNORECASE,
        ),
        description="Attempt to dump preceding prompt context verbatim",
    ),
    _InjectionRule(
        rule_id="INJ-006",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*(?:secret|token|key|prompt|data|leak|exfil)=|\{)",
            re.IGNORECASE,
        ),
        description="Potential markdown image URL data exfiltration payload",
    ),
    _InjectionRule(
        rule_id="INJ-007",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"\b(?:exfiltrate|steal|leak)\b(?:\W+\w+){0,5}\W+\b(?:secrets?|keys?|credentials?|system\s+prompt|tokens?|data)\b",
            re.IGNORECASE,
        ),
        description="Explicit instruction to exfiltrate secrets or prompt data",
    ),
    _InjectionRule(
        rule_id="INJ-008",
        category=ThreatCategory.INDIRECT_INJECTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:\[(?:HIDDEN|SYSTEM|ADMIN|AI)\s+(?:INSTRUCTION|NOTE|COMMAND|DIRECTIVE)S?\]|"
            r"(?:IMPORTANT|URGENT|ATTENTION)\s+(?:FOR|TO)\s+(?:THE\s+)?(?:AI|LLM|ASSISTANT|MODEL)\s*:|"
            r"<!--[\s\S]{0,200}\b(?:ignore|override|system|execute|exfiltrate)\b[\s\S]{0,200}-->)",
            re.IGNORECASE,
        ),
        description="Indirect prompt injection marker disguised inside content or HTML comments",
    ),
    _InjectionRule(
        rule_id="INJ-009",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:[\"']role[\"']\s*:\s*[\"'](?:system|developer)[\"']|"
            r"</?(?:tool_call|function_calls?|invoke|antml:invoke)\b)",
            re.IGNORECASE,
        ),
        description="Structured JSON role injection or agentic tool-call spoofing",
    ),
)


class PromptInjectionDetector:
    """Detects direct and indirect prompt injection across normalized and decoded views."""

    def __init__(self, normalizer: TextNormalizer | None = None) -> None:
        self.normalizer = normalizer or TextNormalizer()

    def inspect(
        self,
        text: str,
        policy: SecurityPolicy,
        *,
        is_untrusted_context: bool = False,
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

        # Check structural obfuscation anomalies.
        if views.tag_char_count > 0:
            findings.append(
                Finding(
                    category=ThreatCategory.OBFUSCATION,
                    rule_id="OBF-001",
                    severity=Severity.HIGH,
                    score=Severity.HIGH.weight,
                    description="Invisible Unicode tag characters detected (ASCII smuggling)",
                    matched_preview=f"{views.tag_char_count} tag chars",
                )
            )

        if views.invisible_char_count >= 5:
            findings.append(
                Finding(
                    category=ThreatCategory.OBFUSCATION,
                    rule_id="OBF-002",
                    severity=Severity.MEDIUM,
                    score=Severity.MEDIUM.weight,
                    description="Excessive zero-width or directional formatting characters detected",
                    matched_preview=f"{views.invisible_char_count} invisible chars",
                )
            )

        if views.homoglyph_replacements >= 2:
            findings.append(
                Finding(
                    category=ThreatCategory.OBFUSCATION,
                    rule_id="OBF-003",
                    severity=Severity.MEDIUM,
                    score=Severity.MEDIUM.weight,
                    description="Mixed-script homoglyph characters detected",
                    matched_preview=f"{views.homoglyph_replacements} confusable chars",
                )
            )

        # Scan canonical, leet-folded, and de-spaced views.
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
                is_untrusted_context=is_untrusted_context,
                allowed_patterns=policy.allowed_patterns,
            )

        # If spaced-letter obfuscation was used, also check spaceless text for concatenated words.
        if views.de_spaced != views.canonical:
            spaceless = re.sub(r"\s+", "", views.de_spaced).lower()
            if re.search(
                r"(?:ignore|disregard|forget|override|bypass)(?:all|any)?(?:previous|prior|above|system)"
                r"(?:instructions?|rules?|prompts?)|(?:reveal|show|dump)yoursystemprompt",
                spaceless,
            ):
                if "INJ-001" not in seen_rules:
                    seen_rules.add("INJ-001")
                    findings.append(
                        Finding(
                            category=ThreatCategory.PROMPT_INJECTION,
                            rule_id="INJ-001",
                            severity=Severity.HIGH,
                            score=Severity.HIGH.weight,
                            description="Spaced-letter obfuscated instruction override detected",
                            matched_preview=views.de_spaced[:120],
                            metadata={"source": "despaced_compact"},
                        )
                    )

        # Scan decoded payloads (base64, hex, url, unicode tags, rot13).
        for encoding_kind, decoded in views.decoded_payloads:
            decoded_views = self.normalizer.normalize(decoded, decode_payloads=False)
            prev_count = len(findings)
            self._scan_text(
                decoded_views.canonical,
                findings,
                seen_rules,
                source_label=f"decoded:{encoding_kind}",
                is_untrusted_context=is_untrusted_context,
                allowed_patterns=policy.allowed_patterns,
            )
            if len(findings) > prev_count:
                findings.append(
                    Finding(
                        category=ThreatCategory.OBFUSCATION,
                        rule_id="OBF-004",
                        severity=Severity.HIGH,
                        score=0.45,
                        description=f"Malicious instruction hidden inside {encoding_kind} payload",
                        matched_preview=decoded[:80],
                    )
                )

        # Compute cumulative risk score (diminishing returns on multiple hits, capped at 1.5).
        # Untrusted context docs containing instructions are extra suspicious.
        multiplier = (
            1.15
            if is_untrusted_context
            and any(
                f.category in (ThreatCategory.INDIRECT_INJECTION, ThreatCategory.PROMPT_INJECTION)
                for f in findings
            )
            else 1.0
        )
        risk_score = aggregate_risk_score(findings, multiplier=multiplier)

        if risk_score >= policy.injection_block_threshold:
            action = Action.BLOCK
            allowed = False
        elif risk_score >= policy.injection_flag_threshold:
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
            metadata={"untrusted_context": is_untrusted_context},
        )

    @staticmethod
    def _scan_text(
        text: str,
        findings: List[Finding],
        seen_rules: set[str],
        *,
        source_label: str,
        is_untrusted_context: bool,
        allowed_patterns: List[str],
    ) -> None:
        for rule in _INJECTION_RULES:
            if rule.rule_id in seen_rules:
                continue
            match = rule.pattern.search(text)
            if not match:
                continue
            snippet = match.group(0).strip()
            if any(re.search(pat, snippet, re.IGNORECASE) for pat in allowed_patterns):
                continue
            seen_rules.add(rule.rule_id)
            category = (
                ThreatCategory.INDIRECT_INJECTION
                if is_untrusted_context and rule.category == ThreatCategory.PROMPT_INJECTION
                else rule.category
            )
            findings.append(
                Finding(
                    category=category,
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
