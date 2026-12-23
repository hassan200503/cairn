"""Local real-execution policy for the service and dashboard.

Real-device writes are off by default. Enabling them is a deliberate local
operator decision: either set ``CAIRN_ENABLE_REAL_EXECUTION=1`` or start the
dashboard with ``--enable-real-execution``. This policy is an additional gate in
front of the ADR-032 executor stack; it is not a substitute for the approval
token, the READY/CLEARED session, or the TRUE safety verdict. The external
crypto/safety reviews (KU-032) remain open, so enabling this is the operator's
explicit risk decision, not a supported configuration.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

ENABLE_ENV: Final = "CAIRN_ENABLE_REAL_EXECUTION"
CONFIRMATION_PHRASE: Final = "I ACCEPT A REAL DEVICE WRITE"


@dataclass(frozen=True, slots=True)
class RealExecutionPolicy:
    """Whether this process permits real-device execution from the service."""

    enabled: bool = False
    confirmation_phrase: str = CONFIRMATION_PHRASE

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> RealExecutionPolicy:
        source = os.environ if env is None else env
        return cls(enabled=source.get(ENABLE_ENV, "") == "1")

    def to_dict(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "default": "disabled",
            "env_var": ENABLE_ENV,
            "confirmation_phrase": self.confirmation_phrase,
            "gate": (
                "ADR-032: real execution additionally requires a READY/CLEARED session, "
                "a TRUE safety verdict, and a verified approval token"
            ),
            "support_note": (
                "The KU-032 external crypto/safety reviews remain open; enabling real "
                "execution is the operator's explicit risk decision, not a supported "
                "configuration."
            ),
        }
