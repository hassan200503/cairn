"""NVIDIA NIM provider.

NVIDIA's hosted NIM catalog exposes an OpenAI-compatible chat-completions API at
https://integrate.api.nvidia.com/v1 (build.nvidia.com/llms.txt, 2026-12-26).
This adapter reuses the OpenAI implementation and only changes the default
endpoint. The free prototype tier is rate-limited rather than billed per token;
that policy belongs to the operator's NVIDIA account, not to Cairn.
"""

from __future__ import annotations

from cairn.agent.providers.openai import OpenAIProvider

NVIDIA_DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"


class NvidiaProvider(OpenAIProvider):
    @property
    def base_url(self) -> str:
        return self.config.validated_base_url(NVIDIA_DEFAULT_BASE_URL)
