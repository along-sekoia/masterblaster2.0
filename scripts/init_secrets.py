"""Create local bootstrap secrets in ./secrets/ (git-ignored). Creates only missing files; never prints values.

Usage:  python scripts/init_secrets.py            (or: docker run --rm -v "$PWD/secrets:/secrets" ... )
"""
from __future__ import annotations

import base64
import os
import secrets
import sys
from pathlib import Path

GENERATORS = {
    "postgres_password": lambda: secrets.token_urlsafe(32),      # schema owner (migrations only)
    "app_db_password": lambda: secrets.token_urlsafe(32),        # runtime role masterblaster_app
    "app_secret_key": lambda: secrets.token_hex(32),
    # Fernet key (32 url-safe base64 bytes); one per line, first one encrypts (see core/secrets.py)
    "encryption_keys": lambda: base64.urlsafe_b64encode(os.urandom(32)).decode(),
    # local Elastic test stack (compose profile "elastic")
    "elastic_password": lambda: secrets.token_urlsafe(24),
    "kibana_system_password": lambda: secrets.token_urlsafe(24),
    "kibana_encryption_key": lambda: secrets.token_hex(32),
}


def main(target: str = "secrets") -> int:
    """The folder is owner-only (0700); files are 0644 so the containers' unprivileged users can read their
    bind-mounted copies (Compose file secrets keep host permissions)."""
    out = Path(target)
    out.mkdir(parents=True, exist_ok=True)
    try:
        out.chmod(0o700)
    except OSError:
        pass
    created = []
    for name, gen in GENERATORS.items():
        path = out / name
        if not (path.exists() and path.read_text().strip()):
            path.write_text(gen() + "\n", encoding="utf-8")
            created.append(name)
        try:
            path.chmod(0o644)
        except OSError:
            pass
    print(f"secrets in {out.resolve()}: created {created or 'nothing (all present)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
