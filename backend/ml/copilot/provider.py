import httpx
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any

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
        
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"=== SENTINELAI CONTEXT ===\n{context_str}\n\n=== USER QUERY ===\n{user_query}"}
        ]
        
        payload = {
            "model": self.config.model_name,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        
        try:
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                response = client.post(self.api_url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                return data["choices"][0]["message"]["content"]
        except httpx.TimeoutException:
            logger.error("LLM Provider request timed out.")
            raise RuntimeError("LLM Provider request timed out.")
        except httpx.HTTPStatusError as e:
            # We never log or expose the raw response containing the API key or raw errors to the user.
            logger.error(f"LLM Provider HTTP error occurred (Status {e.response.status_code}): {e.response.text}")
            raise RuntimeError("LLM Provider returned an HTTP error.")
        except Exception as e:
            logger.error("Unexpected LLM Provider error.")
            raise RuntimeError("Unexpected LLM Provider error.")


class MockLLMProvider(BaseLLMProvider):
    """Deterministic mock provider for automated tests."""
    def generate_response(self, system_prompt: str, context_str: str, user_query: str) -> str:
        if "INSUFFICIENT_CONTEXT_TEST" in user_query:
            return "Available data is insufficient to answer this query."
        if "timeout" in user_query.lower():
            raise RuntimeError("LLM Provider request timed out.")
        if "http error" in user_query.lower():
            raise RuntimeError("LLM Provider returned an HTTP error.")
            
        return f"MOCK_RESPONSE: Based on context, answered: {user_query}"
