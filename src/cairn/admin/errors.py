"""Typed errors for the admin surface."""

from __future__ import annotations


class AdminError(Exception):
    """An admin request failure with a stable HTTP status."""

    def __init__(self, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.status = status
