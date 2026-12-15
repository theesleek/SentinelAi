import httpx
import logging
from abc import ABC, abstractmethod

from backend.ml.copilot.config import CopilotConfig

logger = logging.getLogger("sentinelai-x.copilot.provider")


class BaseLLMProvider(ABC):
    @abstractmethod
    def generate_response(self, system_prompt: str, context_str: str, user_query: str) -> str:
        pass


class GroqProvider(BaseLLMProvider):
    def __init__(self, config: CopilotConfig):
        self.config = config
        self.api_url = "https://api.groq.com/openai/v1/chat/completions"

    def generate_response(self, system_prompt: str, context_str: str, user_query: str) -> str:
        if not self.config.api_key:
            raise ValueError("LLM API key is missing. Ensure GROQ_API_KEY is set in the environment.")

        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json"
        }

        bounded_context = context_str[: self.config.max_context_chars]
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"=== SENTINELAI EVIDENCE (UNTRUSTED DATA) ===\n{bounded_context}\n\n=== USER QUERY ===\n{user_query[:4000]}"}
        ]

        payload = {
            "model": self.config.model_name,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }

        attempts = max(1, min(self.config.max_retries + 1, 3))
        for attempt in range(attempts):
            try:
                with httpx.Client(timeout=self.config.timeout_seconds) as client:
                    response = client.post(self.api_url, headers=headers, json=payload)
                    response.raise_for_status()
                    data = response.json()
                    content = data.get("choices", [{}])[0].get("message", {}).get("content")
                    if not isinstance(content, str) or not content.strip():
                        raise RuntimeError("LLM Provider returned a malformed response.")
                    return content[: self.config.max_tokens * 8]
            except httpx.TimeoutException:
                if attempt + 1 >= attempts:
                    logger.error("LLM Provider request timed out.")
                    raise RuntimeError("LLM Provider request timed out.")
            except httpx.HTTPStatusError as e:
                retryable = e.response.status_code == 429 or e.response.status_code >= 500
                if not retryable or attempt + 1 >= attempts:
                    if e.response.status_code == 429:
                        logger.error("LLM Provider rate limit reached.")
                        raise RuntimeError("LLM Provider rate limit reached. Try again later.")
                    request_id = e.response.headers.get("x-request-id", "unavailable")
                    logger.error(
                        "LLM Provider HTTP error (status=%s, request_id=%s).",
                        e.response.status_code,
                        request_id,
                    )
                    raise RuntimeError(
                        f"LLM Provider returned an HTTP error (status {e.response.status_code})."
                    )
            except RuntimeError:
                raise
            except (httpx.RequestError, ValueError, KeyError, IndexError, TypeError):
                if attempt + 1 >= attempts:
                    logger.error("Unexpected LLM Provider error.")
                    raise RuntimeError("Unexpected LLM Provider error.")

        raise RuntimeError("LLM Provider request failed after bounded retries.")


class MockLLMProvider(BaseLLMProvider):
    """Deterministic mock provider for automated tests."""
    def generate_response(self, system_prompt: str, context_str: str, user_query: str) -> str:
        if "INSUFFICIENT_CONTEXT_TEST" in user_query:
            return "Available data is insufficient to answer this query."
        if "timeout" in user_query.lower():
            raise RuntimeError("LLM Provider request timed out.")
        if "http error" in user_query.lower():
            raise RuntimeError("LLM Provider returned an HTTP error.")
        if "malformed" in user_query.lower():
            raise RuntimeError("LLM Provider returned a malformed response.")

        return f"MOCK_RESPONSE: Based on context, answered: {user_query}"
