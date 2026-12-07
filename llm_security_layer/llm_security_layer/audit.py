"""Structured security audit logging (without leaking raw secrets or PII)."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from .models import Action, Finding


@dataclass(frozen=True)
class AuditEvent:
    timestamp: float
    stage: str
    action: Action
    allowed: bool
    risk_score: float
    session_id: Optional[str]
    findings: List[Dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "stage": self.stage,
            "action": self.action.value,
            "allowed": self.allowed,
            "risk_score": round(self.risk_score, 4),
            "session_id": self.session_id,
            "findings": self.findings,
            "latency_ms": round(self.latency_ms, 3),
            "metadata": self.metadata,
        }


class AuditLogger:
    """Thread-safe security audit logger with bounded in-memory history and optional JSONL sink."""

    def __init__(self, *, max_events: int = 1000, log_path: Optional[str | Path] = None) -> None:
        self._events: Deque[AuditEvent] = deque(maxlen=max_events)
        self._lock = threading.Lock()
        self._log_path = Path(log_path) if log_path else None
        if self._log_path:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        stage: str,
        action: Action,
        allowed: bool,
        risk_score: float,
        findings: List[Finding],
        latency_ms: float = 0.0,
        session_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        event = AuditEvent(
            timestamp=time.time(),
            stage=stage,
            action=action,
            allowed=allowed,
            risk_score=risk_score,
            session_id=session_id,
            findings=[f.to_dict() for f in findings],
            latency_ms=latency_ms,
            metadata=metadata or {},
        )
        with self._lock:
            self._events.append(event)
            if self._log_path:
                with self._log_path.open("a", encoding="utf-8") as fp:
                    fp.write(json.dumps(event.to_dict()) + "\n")
        return event

    def recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._events)[-limit:]
        return [e.to_dict() for e in items]
