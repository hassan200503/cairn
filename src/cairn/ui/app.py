"""HTTP-facing adapter over the application service layer."""

from __future__ import annotations

from cairn.service.app import ServiceError, dispatch

MAX_BODY_BYTES = 1 * 1024 * 1024

__all__ = ["MAX_BODY_BYTES", "ServiceError", "dispatch"]
