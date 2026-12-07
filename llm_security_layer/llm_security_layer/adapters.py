"""Integration adapters for popular LLM SDKs and web middleware."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from .models import SecurityDecision
from .pipeline import SecurityLayer


class OpenAICompatibleGuard:
    """Wraps an OpenAI-compatible client (e.g. `client.chat.completions.create`)."""

    def __init__(self, client: Any, security: Optional[SecurityLayer] = None) -> None:
        self.client = client
        self.security = security or SecurityLayer()

    def chat_create(
        self,
        *,
        model: str,
        messages: Sequence[Dict[str, Any]],
        context_docs: Optional[Sequence[str]] = None,
        session_id: Optional[str] = None,
        raise_on_block: bool = False,
        **kwargs: Any,
    ) -> SecurityDecision:
        def _call_openai(protected_msgs: List[Dict[str, Any]]) -> str:
            resp = self.client.chat.completions.create(
                model=model,
                messages=protected_msgs,
                **kwargs,
            )
            return resp.choices[0].message.content or ""

        return self.security.protect_chat(
            messages,
            _call_openai,
            context_docs=context_docs,
            session_id=session_id,
            raise_on_block=raise_on_block,
        )


class GeminiGuard:
    """Wraps a Google GenAI client (`client.models.generate_content`) with SecurityLayer."""

    def __init__(self, client: Any, security: Optional[SecurityLayer] = None) -> None:
        self.client = client
        self.security = security or SecurityLayer()

    def generate_content(
        self,
        *,
        model: str,
        prompt: str,
        system_instruction: Optional[str] = None,
        context_docs: Optional[Sequence[str]] = None,
        session_id: Optional[str] = None,
        raise_on_block: bool = False,
        **kwargs: Any,
    ) -> SecurityDecision:
        messages: List[Dict[str, Any]] = []
        if system_instruction:
            messages.append({"role": "system", "content": system_instruction})
        messages.append({"role": "user", "content": prompt})

        def _call_gemini(protected_msgs: List[Dict[str, Any]]) -> str:
            sys_parts = [m["content"] for m in protected_msgs if m.get("role") == "system"]
            user_parts = [m["content"] for m in protected_msgs if m.get("role") != "system"]
            call_kwargs = dict(kwargs)
            if sys_parts:
                cfg = dict(call_kwargs.get("config") or {})
                cfg["system_instruction"] = "\n\n".join(sys_parts)
                call_kwargs["config"] = cfg
            resp = self.client.models.generate_content(
                model=model,
                contents="\n\n".join(user_parts),
                **call_kwargs,
            )
            return getattr(resp, "text", "") or ""

        return self.security.protect_chat(
            messages,
            _call_gemini,
            context_docs=context_docs,
            session_id=session_id,
            raise_on_block=raise_on_block,
        )
