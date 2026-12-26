"""Local administration: passcode + PC passkey authentication and AI settings."""

from cairn.admin.auth import AdminAuthStore, generate_passcode, normalize_passcode
from cairn.admin.errors import AdminError
from cairn.admin.service import AdminService

__all__ = [
    "AdminAuthStore",
    "AdminError",
    "AdminService",
    "generate_passcode",
    "normalize_passcode",
]
