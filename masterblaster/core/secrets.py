"""Encryption at rest for secrets stored in the database (SIEM credentials, per-customer destination keys).

Keys are Fernet keys from the ``encryption_keys`` bootstrap secret, one per line. The FIRST key encrypts; every key
decrypts. To rotate: put a new key first, keep the old ones, run ``rotate`` over stored values, then drop old keys.
"""
from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

PREFIX = "mbenc:v1:"


class SecretBox:
    def __init__(self, keys: tuple[str, ...] | list[str]):
        if not keys:
            raise ValueError("at least one encryption key is required")
        self._fernet = MultiFernet([Fernet(k.encode() if isinstance(k, str) else k) for k in keys])

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode()

    def encrypt(self, value: str | None) -> str | None:
        if not value:
            return None
        return PREFIX + self._fernet.encrypt(value.encode()).decode()

    def decrypt(self, stored: str | None) -> str | None:
        """Returns None for empty values; raises for values that no current key can open."""
        if not stored:
            return None
        if not stored.startswith(PREFIX):
            raise ValueError("value is not an encrypted MasterBlaster secret")
        try:
            return self._fernet.decrypt(stored[len(PREFIX):].encode()).decode()
        except InvalidToken as exc:
            raise ValueError("secret cannot be decrypted with the configured keys") from exc

    def rotate(self, stored: str | None) -> str | None:
        """Re-encrypt with the current first key."""
        if not stored:
            return None
        return PREFIX + self._fernet.rotate(stored[len(PREFIX):].encode()).decode()

    @staticmethod
    def hint(value: str | None) -> str:
        """What a UI may show instead of a secret."""
        if not value:
            return ""
        return "••••" + value[-4:] if len(value) > 8 else "••••"
