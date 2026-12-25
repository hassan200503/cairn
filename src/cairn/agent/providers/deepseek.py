"""DeepSeek provider.

DeepSeek exposes an OpenAI-compatible chat-completions API. This adapter
reuses the OpenAI implementation and only changes the default endpoint. Any
observed differences are handled in the shared parser.
"""

from __future__ import annotations

from cairn.agent.providers.openai import OpenAIProvider


class DeepSeekProvider(OpenAIProvider):
    @property
    def base_url(self) -> str:
        return self.config.validated_base_url("https://api.deepseek.com")
