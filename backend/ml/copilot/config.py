import os
from pydantic import BaseModel

class CopilotConfig(BaseModel):
    model_name: str = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")
    temperature: float = 0.1
    max_tokens: int = 1024
    timeout_seconds: int = 15
    max_retries: int = 2
    max_context_chars: int = 24000
    api_key: str = os.getenv("GROQ_API_KEY", "")

DEFAULT_COPILOT_CONFIG = CopilotConfig()
