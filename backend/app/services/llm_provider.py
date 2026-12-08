from abc import ABC, abstractmethod
import re
from typing import Any, Dict, List, Optional

import httpx
from pydantic import BaseModel

from app.core.config import get_settings


class LLMProviderStatus(BaseModel):
    provider: str
    model: str
    api_key_configured: bool
    llm_enabled_flag: bool
    active: bool
    mode: str
    status_message: str


class LLMCompletionResult(BaseModel):
    used_llm: bool
    method: str
    provider: str
    model: Optional[str] = None
    content: Optional[str] = None
    usage: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def _scrub_secret(text: str, api_key: str) -> str:
    cleaned = str(text or "")
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    return re.sub(r"sk-or-v1-[A-Za-z0-9_-]+", "[REDACTED]", cleaned)


class BaseLLMProvider(ABC):
    """Reusable LLM provider abstraction decoupling agents from any specific vendor."""

    @abstractmethod
    def get_status(self) -> LLMProviderStatus:
        raise NotImplementedError

    @abstractmethod
    def is_available(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def generate_structured_text(self, system_prompt: str, user_prompt: str) -> LLMCompletionResult:
        raise NotImplementedError


class OpenRouterLLMProvider(BaseLLMProvider):
    """
    OpenRouter provider implementation.
    External HTTP calls remain strictly disabled unless both OPENROUTER_API_KEY
    is set and LLM_ENABLED=true in backend environment variables.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        enabled_flag: bool,
        timeout_seconds: int = 15,
        enabled_agents: Optional[List[str]] = None,
        agent_key: Optional[str] = None,
    ):
        self.api_key = (api_key or "").strip()
        self.base_url = (base_url or "https://openrouter.ai/api/v1").rstrip("/")
        self.model = model or "openai/gpt-4o-mini"
        self.enabled_flag = bool(enabled_flag)
        self.timeout_seconds = timeout_seconds
        self.enabled_agents = [a.strip().lower() for a in (enabled_agents or ["*"]) if a.strip()]
        self.agent_key = agent_key.strip().lower() if agent_key else None

    def _is_agent_allowed(self) -> bool:
        if not self.enabled_agents or "*" in self.enabled_agents or "all" in self.enabled_agents:
            return True
        if self.agent_key is None:
            return False
        return self.agent_key in self.enabled_agents

    def is_available(self) -> bool:
        return bool(self.api_key and self.enabled_flag and self._is_agent_allowed())

    def get_status(self) -> LLMProviderStatus:
        has_key = bool(self.api_key)
        allowed = self._is_agent_allowed()
        active = self.is_available()
        if not has_key:
            msg = "LLM integration not configured (OPENROUTER_API_KEY missing); running deterministic baseline mode."
        elif not self.enabled_flag:
            msg = "OPENROUTER_API_KEY present but LLM_ENABLED=false; running deterministic baseline mode."
        elif not allowed:
            msg = (
                f"LLM pilot enabled only for {', '.join(self.enabled_agents)}; "
                f"running deterministic mode for '{self.agent_key or 'system'}'."
            )
        else:
            msg = f"OpenRouter LLM active ({self.model})."

        return LLMProviderStatus(
            provider="openrouter",
            model=self.model,
            api_key_configured=has_key,
            llm_enabled_flag=self.enabled_flag,
            active=active,
            mode="llm_assisted" if active else "deterministic_baseline",
            status_message=msg,
        )

    def generate_structured_text(self, system_prompt: str, user_prompt: str) -> LLMCompletionResult:
        if not self.is_available():
            status = self.get_status()
            return LLMCompletionResult(
                used_llm=False,
                method="deterministic_rules",
                provider="openrouter",
                model=self.model,
                content=None,
                error=status.status_message,
            )

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://cyberpatrol.tnpolice.local",
            "X-Title": "CYBER PATROL AI",
        }
        payload: Dict[str, Any] = {
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": 220,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices") or []
                usage_raw = data.get("usage")
                usage_data = usage_raw if isinstance(usage_raw, dict) else None
                message = choices[0].get("message") if choices else None
                text = (message or {}).get("content") if isinstance(message, dict) else None
                if not text or not str(text).strip():
                    return LLMCompletionResult(
                        used_llm=False,
                        method="deterministic_rules",
                        provider="openrouter",
                        model=self.model,
                        content=None,
                        usage=usage_data,
                        error="OpenRouter returned an empty response payload; fell back to deterministic baseline.",
                    )
                return LLMCompletionResult(
                    used_llm=True,
                    method="llm_assisted",
                    provider="openrouter",
                    model=str(data.get("model") or self.model),
                    content=str(text).strip(),
                    usage=usage_data,
                )
        except httpx.TimeoutException:
            return LLMCompletionResult(
                used_llm=False,
                method="deterministic_rules",
                provider="openrouter",
                model=self.model,
                content=None,
                error=f"OpenRouter request timed out after {self.timeout_seconds}s; fell back to deterministic baseline.",
            )
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code if exc.response is not None else 0
            if code in {401, 403}:
                err_msg = f"OpenRouter authentication error (HTTP {code}); fell back to deterministic baseline."
            elif code == 402:
                err_msg = "OpenRouter account credits/billing required (HTTP 402); fell back to deterministic baseline."
            elif code == 429:
                err_msg = "OpenRouter rate limit exceeded (HTTP 429); fell back to deterministic baseline."
            else:
                err_msg = f"OpenRouter returned HTTP {code}; fell back to deterministic baseline."
            return LLMCompletionResult(
                used_llm=False,
                method="deterministic_rules",
                provider="openrouter",
                model=self.model,
                content=None,
                error=_scrub_secret(err_msg, self.api_key),
            )
        except httpx.RequestError as exc:
            return LLMCompletionResult(
                used_llm=False,
                method="deterministic_rules",
                provider="openrouter",
                model=self.model,
                content=None,
                error=_scrub_secret(
                    f"OpenRouter transport error ({type(exc).__name__}); fell back to deterministic baseline.",
                    self.api_key,
                ),
            )
        except Exception as exc:
            return LLMCompletionResult(
                used_llm=False,
                method="deterministic_rules",
                provider="openrouter",
                model=self.model,
                content=None,
                error=_scrub_secret(
                    f"LLM processing error ({type(exc).__name__}); fell back to deterministic baseline.",
                    self.api_key,
                ),
            )


def safe_generate_unverified_assist(
    system_prompt: str,
    user_prompt: str,
    agent_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Shared helper invoking the configured LLM provider ONLY when enabled and available.
    Always returns a structured non-authoritative envelope and falls back deterministically
    without ever inventing evidence, correlations, or legal determinations.
    """
    provider = get_llm_provider(agent_key=agent_key)
    status_obj = provider.get_status()
    if not provider.is_available():
        return {
            "used_llm": False,
            "method": "deterministic_baseline",
            "provider": status_obj.provider,
            "model": status_obj.model,
            "unverified_analytical_assistance": True,
            "label": "Unverified Analytical Assistance — Not Verified Evidence",
            "content": None,
            "usage": None,
            "fallback_reason": status_obj.status_message,
        }

    completion = provider.generate_structured_text(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )
    return {
        "used_llm": bool(completion.used_llm and completion.content),
        "method": completion.method,
        "provider": completion.provider,
        "model": completion.model,
        "unverified_analytical_assistance": True,
        "label": "Unverified Analytical Assistance — Not Verified Evidence",
        "content": completion.content if completion.used_llm else None,
        "usage": completion.usage,
        "fallback_reason": completion.error,
    }


def get_llm_provider(agent_key: Optional[str] = None) -> BaseLLMProvider:
    settings = get_settings()
    return OpenRouterLLMProvider(
        api_key=settings.openrouter_api_key,
        base_url=settings.openrouter_base_url,
        model=settings.openrouter_model,
        enabled_flag=settings.llm_enabled,
        timeout_seconds=settings.llm_timeout_seconds,
        enabled_agents=settings.enabled_llm_agents,
        agent_key=agent_key,
    )
