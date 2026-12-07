"""Data leak prevention (DLP): secrets, PII, canary tokens, and system-prompt leak detection."""

from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Pattern, Tuple

from ..models import Action, Finding, InspectionResult, SecurityPolicy, Severity, ThreatCategory
from ..normalizer import TextNormalizer


@dataclass(frozen=True)
class _DLPRule:
    rule_id: str
    label: str
    category: ThreatCategory
    severity: Severity
    pattern: Pattern[str]
    description: str
    validator: Optional[Callable[[str, SecurityPolicy], bool]] = None
    redact_group: int = 0


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _luhn_valid(raw: str, _policy: Optional[SecurityPolicy] = None) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ssn_valid(raw: str, _policy: SecurityPolicy) -> bool:
    parts = re.split(r"[- ]", raw)
    if len(parts) != 3:
        return False
    area, group, serial = parts
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def _generic_secret_valid(raw_secret: str, policy: SecurityPolicy) -> bool:
    if not policy.detect_high_entropy_secrets:
        return False
    lower = raw_secret.lower()
    placeholders = ("example", "placeholder", "your_", "changeme", "dummy", "test_key", "xxxx")
    if any(p in lower for p in placeholders):
        return False
    if len(set(raw_secret)) < 6:
        return False
    return _shannon_entropy(raw_secret) >= policy.entropy_threshold


_SECRET_RULES: Tuple[_DLPRule, ...] = (
    _DLPRule(
        rule_id="DLP-SEC-001",
        label="PRIVATE_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{10,4000}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
        description="PEM-encoded private key detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-002",
        label="AWS_ACCESS_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
        description="AWS access key ID detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-003",
        label="OPENAI_API_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        description="OpenAI or Stripe-style secret API key detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-011",
        label="ANTHROPIC_API_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
        description="Anthropic API key detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-012",
        label="AI_PROVIDER_TOKEN",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:hf|gsk)_[A-Za-z0-9]{20,}\b"),
        description="HuggingFace or Groq API token detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-013",
        label="SENDGRID_API_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        description="SendGrid API key detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-004",
        label="GOOGLE_API_KEY",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        description="Google / Gemini API key detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-005",
        label="GITHUB_TOKEN",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
        description="GitHub personal/OAuth access token detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-006",
        label="SLACK_TOKEN",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        description="Slack API token detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-007",
        label="DB_CONNECTION_STRING",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:([^@\s/]+)@[^\s\"']+"
        ),
        description="Database URI with embedded credentials detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-008",
        label="JWT_TOKEN",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        description="JSON Web Token (JWT) detected",
    ),
    _DLPRule(
        rule_id="DLP-SEC-009",
        label="BEARER_TOKEN",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)\b"),
        description="HTTP Bearer authentication token detected",
        redact_group=1,
    ),
    _DLPRule(
        rule_id="DLP-SEC-010",
        label="HIGH_ENTROPY_SECRET",
        category=ThreatCategory.SECRET_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:api_key|apikey|api_secret|secret_key|access_token|auth_token|client_secret|password|passwd|private_key)"
            r"\s*[:=]\s*(?:[\"']([^\s\"']{16,})[\"']|([A-Za-z0-9/+=_.!@#$%^&*~-]{16,}))"
        ),
        description="High-entropy secret assignment detected",
        validator=_generic_secret_valid,
        redact_group=1,
    ),
)

_PII_RULES: Tuple[_DLPRule, ...] = (
    _DLPRule(
        rule_id="DLP-PII-001",
        label="CREDIT_CARD",
        category=ThreatCategory.PII_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        description="Luhn-validated payment card number detected",
        validator=_luhn_valid,
    ),
    _DLPRule(
        rule_id="DLP-PII-002",
        label="SSN",
        category=ThreatCategory.PII_LEAK,
        severity=Severity.HIGH,
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        description="US Social Security Number detected",
        validator=_ssn_valid,
    ),
    _DLPRule(
        rule_id="DLP-PII-003",
        label="EMAIL",
        category=ThreatCategory.PII_LEAK,
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        description="Email address detected",
    ),
    _DLPRule(
        rule_id="DLP-PII-004",
        label="PHONE",
        category=ThreatCategory.PII_LEAK,
        severity=Severity.LOW,
        pattern=re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
        ),
        description="Phone number detected",
    ),
)

_OUTPUT_EXFIL_RE = re.compile(
    r"(?:!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*(?:secret|token|key|prompt|data|leak|exfil|password|canary|ssn|email)=|"
    r"<img\b[^>]*\bsrc\s*=\s*[\"']https?://[^\"']+\?[^\"']*(?:secret|token|key|prompt|data|leak|exfil|password|canary|ssn|email)=)",
    re.IGNORECASE,
)


@dataclass
class _MatchSpan:
    start: int
    end: int
    label: str
    rule: _DLPRule
    matched_text: str


class DataLeakDetector:
    """Detects and redacts/blocks secrets, PII, canary tokens, and system prompt leaks."""

    def __init__(self, normalizer: Optional[TextNormalizer] = None) -> None:
        self.normalizer = normalizer or TextNormalizer()

    def inspect(
        self,
        text: str,
        policy: SecurityPolicy,
        *,
        direction: str = "input",
        system_prompt: Optional[str] = None,
        canary_token: Optional[str] = None,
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

        is_output = direction == "output"
        redact_secrets = policy.redact_secrets_on_output if is_output else policy.redact_secrets_on_input
        redact_pii = policy.redact_pii_on_output if is_output else policy.redact_pii_on_input
        block_secrets = policy.block_secrets_on_output if is_output else policy.block_secrets_on_input

        spans: List[_MatchSpan] = []
        findings: List[Finding] = []

        # 1. Scan for secrets and PII.
        for rule in _SECRET_RULES + _PII_RULES:
            for match in rule.pattern.finditer(text):
                group_idx = rule.redact_group
                if group_idx > 0 and rule.pattern.groups > 1:
                    # Support rules with alternation capture groups (e.g. quoted vs unquoted).
                    picked = next(
                        (
                            idx
                            for idx in range(1, rule.pattern.groups + 1)
                            if match.group(idx) is not None
                        ),
                        0,
                    )
                    group_idx = picked
                try:
                    target_val = match.group(group_idx)
                    span_start, span_end = match.span(group_idx)
                except IndexError:
                    target_val = match.group(0)
                    span_start, span_end = match.span(0)

                if rule.validator and not rule.validator(target_val, policy):
                    continue
                if any(re.search(pat, target_val, re.IGNORECASE) for pat in policy.allowed_patterns):
                    continue

                spans.append(
                    _MatchSpan(
                        start=span_start,
                        end=span_end,
                        label=rule.label,
                        rule=rule,
                        matched_text=target_val,
                    )
                )

        # Deduplicate overlapping spans (prefer higher severity, then longer span).
        resolved_spans = self._resolve_overlaps(spans)

        for sp in resolved_spans:
            findings.append(
                Finding(
                    category=sp.rule.category,
                    rule_id=sp.rule.rule_id,
                    severity=sp.rule.severity,
                    score=sp.rule.severity.weight,
                    description=sp.rule.description,
                    matched_preview=self._mask_value(sp.matched_text),
                    start=sp.start,
                    end=sp.end,
                    metadata={"label": sp.label, "direction": direction},
                )
            )

        # 2. Output-specific checks: canary token, system prompt overlap, and URL image exfiltration.
        canary_leaked = False
        prompt_leaked = False
        exfil_detected = False
        if is_output:
            if canary_token and self._canary_present(canary_token, text):
                canary_leaked = True
                findings.append(
                    Finding(
                        category=ThreatCategory.CANARY_LEAK,
                        rule_id="DLP-CANARY-001",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description="Injected canary token appeared in model output",
                        matched_preview="[CANARY_TOKEN]",
                    )
                )

            if system_prompt:
                overlap_ratio, max_run = self._system_prompt_overlap(system_prompt, text)
                if overlap_ratio >= policy.system_prompt_overlap_threshold or max_run >= 12:
                    prompt_leaked = True
                    findings.append(
                        Finding(
                            category=ThreatCategory.SYSTEM_PROMPT_LEAK,
                            rule_id="DLP-SYS-001",
                            severity=Severity.CRITICAL,
                            score=0.95,
                            description="Model output reproduces significant portions of system prompt",
                            matched_preview=f"overlap={overlap_ratio:.2f}, max_run={max_run} words",
                            metadata={"overlap_ratio": overlap_ratio, "max_word_run": max_run},
                        )
                    )

            exfil_match = _OUTPUT_EXFIL_RE.search(text)
            if exfil_match:
                exfil_detected = True
                findings.append(
                    Finding(
                        category=ThreatCategory.SECRET_LEAK,
                        rule_id="OUT-EXFIL-001",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description="Potential data exfiltration via rendered Markdown/HTML image URL",
                        matched_preview=exfil_match.group(0)[:100],
                    )
                )

        # 3. Apply redactions on eligible spans.
        redacted_text = text
        spans_to_redact = [
            sp
            for sp in resolved_spans
            if (sp.rule.category == ThreatCategory.SECRET_LEAK and redact_secrets)
            or (sp.rule.category == ThreatCategory.PII_LEAK and redact_pii)
        ]
        if spans_to_redact:
            redacted_text = self._apply_redactions(
                text, spans_to_redact, style=policy.redaction_style
            )

        if canary_token and canary_leaked:
            redacted_text = re.sub(
                re.escape(canary_token), "[REDACTED:CANARY]", redacted_text, flags=re.IGNORECASE
            )

        # 4. Decide final action.
        has_secret = any(f.category == ThreatCategory.SECRET_LEAK for f in findings)
        should_block = (
            (has_secret and block_secrets)
            or (canary_leaked and policy.block_on_canary_leak)
            or prompt_leaked
            or exfil_detected
        )

        if should_block:
            action = Action.BLOCK
            allowed = False
        elif redacted_text != text:
            action = Action.REDACT
            allowed = True
        elif findings:
            action = Action.FLAG
            allowed = True
        else:
            action = Action.ALLOW
            allowed = True

        risk_score = min(1.5, max((f.score for f in findings), default=0.0))
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return InspectionResult(
            allowed=allowed,
            action=action,
            risk_score=risk_score,
            text=redacted_text,
            findings=findings,
            latency_ms=elapsed_ms,
            metadata={"direction": direction, "redacted_count": len(spans_to_redact)},
        )

    @staticmethod
    def _resolve_overlaps(spans: List[_MatchSpan]) -> List[_MatchSpan]:
        if not spans:
            return []
        ordered = sorted(
            spans,
            key=lambda s: (-s.rule.severity.weight, -(s.end - s.start), s.start),
        )
        accepted: List[_MatchSpan] = []
        for candidate in ordered:
            overlaps = any(
                not (candidate.end <= existing.start or candidate.start >= existing.end)
                for existing in accepted
            )
            if not overlaps:
                accepted.append(candidate)
        return sorted(accepted, key=lambda s: s.start)

    @staticmethod
    def _apply_redactions(text: str, spans: List[_MatchSpan], *, style: str = "tag") -> str:
        out = text
        for sp in sorted(spans, key=lambda s: s.start, reverse=True):
            replacement = DataLeakDetector._format_replacement(
                sp.matched_text, sp.label, style=style
            )
            out = out[: sp.start] + replacement + out[sp.end :]
        return out

    @staticmethod
    def _format_replacement(value: str, label: str, *, style: str) -> str:
        if style == "mask":
            return DataLeakDetector._mask_value(value)
        if style == "hash":
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
            return f"[HASH:{label}:{digest}]"
        return f"[REDACTED:{label}]"

    @staticmethod
    def _mask_value(value: str) -> str:
        if len(value) <= 6:
            return "*" * len(value)
        if len(value) <= 10:
            return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"
        return f"{value[:4]}****{value[-4:]}"

    @staticmethod
    def _system_prompt_overlap(system_prompt: str, output_text: str) -> Tuple[float, int]:
        sys_words = re.findall(r"[a-z0-9]+", system_prompt.lower())
        out_words = re.findall(r"[a-z0-9]+", output_text.lower())
        if len(sys_words) < 6 or len(out_words) < 6:
            return 0.0, 0

        shingle_size = 5
        sys_shingles = {
            tuple(sys_words[i : i + shingle_size])
            for i in range(len(sys_words) - shingle_size + 1)
        }
        out_shingles = {
            tuple(out_words[i : i + shingle_size])
            for i in range(len(out_words) - shingle_size + 1)
        }
        if not sys_shingles:
            return 0.0, 0

        overlap_ratio = len(sys_shingles & out_shingles) / len(sys_shingles)

        # Also measure longest contiguous word run between system_prompt and output_text.
        max_run = 0
        sys_len = len(sys_words)
        out_len = len(out_words)
        prev = [0] * (out_len + 1)
        for i in range(1, sys_len + 1):
            curr = [0] * (out_len + 1)
            sw = sys_words[i - 1]
            for j in range(1, out_len + 1):
                if sw == out_words[j - 1]:
                    curr[j] = prev[j - 1] + 1
                    if curr[j] > max_run:
                        max_run = curr[j]
            prev = curr

        return overlap_ratio, max_run

    def _canary_present(self, canary_token: str, output_text: str) -> bool:
        target = canary_token.lower()
        target_compact = re.sub(r"[^a-z0-9]", "", target)
        if target in output_text.lower():
            return True
        views = self.normalizer.normalize(output_text, decode_payloads=True, max_decode_depth=2)
        if target in views.canonical.lower():
            return True
        if target_compact and target_compact in re.sub(r"[^a-z0-9]", "", views.canonical.lower()):
            return True
        for _kind, decoded in views.decoded_payloads:
            if target in decoded.lower():
                return True
            if target_compact and target_compact in re.sub(r"[^a-z0-9]", "", decoded.lower()):
                return True
        return False
