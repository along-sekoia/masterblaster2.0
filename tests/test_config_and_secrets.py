import pytest

from masterblaster.core import config
from masterblaster.core.config import ConfigError, database_url, read_secret
from masterblaster.core.secrets import SecretBox


def test_secret_file_wins_over_env(tmp_path, monkeypatch):
    f = tmp_path / "pw"
    f.write_text("from-file\n")
    monkeypatch.setenv("MB_X", "from-env")
    monkeypatch.setenv("MB_X_FILE", str(f))
    assert read_secret("x", env="MB_X") == "from-file"


def test_secrets_dir_then_env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path)
    monkeypatch.setenv("MB_Y", "from-env")
    assert read_secret("y", env="MB_Y") == "from-env"
    (tmp_path / "y").write_text("from-docker-secret")
    assert read_secret("y", env="MB_Y") == "from-docker-secret"


def test_missing_required_secret_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path)
    monkeypatch.delenv("MB_NOPE", raising=False)
    with pytest.raises(ConfigError):
        read_secret("nope", env="MB_NOPE")
    assert read_secret("nope", env="MB_NOPE", required=False) is None


def test_runtime_and_owner_roles_are_different(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SECRETS_DIR", tmp_path)
    monkeypatch.delenv("MB_DATABASE_URL", raising=False)
    monkeypatch.delenv("MB_OWNER_DATABASE_URL", raising=False)
    monkeypatch.setenv("MB_APP_DB_PASSWORD", "app-pw")
    monkeypatch.setenv("MB_POSTGRES_PASSWORD", "owner-pw")
    assert "//masterblaster_app:app-pw@" in database_url("app")
    assert "//masterblaster:owner-pw@" in database_url("owner")
    assert "owner-pw" not in database_url("app")


def test_encrypt_decrypt_and_never_plaintext():
    box = SecretBox([SecretBox.generate_key()])
    stored = box.encrypt("intake-key-123456")
    assert stored.startswith("mbenc:v1:") and "intake-key" not in stored
    assert box.decrypt(stored) == "intake-key-123456"
    assert box.encrypt("") is None and box.decrypt(None) is None
    assert box.hint("intake-key-123456") == "••••3456"


def test_key_rotation():
    old, new = SecretBox.generate_key(), SecretBox.generate_key()
    stored_old = SecretBox([old]).encrypt("s3cret-value")
    both = SecretBox([new, old])                       # new key first: encrypts; old still decrypts
    assert both.decrypt(stored_old) == "s3cret-value"
    rotated = both.rotate(stored_old)
    assert SecretBox([new]).decrypt(rotated) == "s3cret-value"   # old key can now be removed


def test_wrong_key_is_an_error_not_silence():
    stored = SecretBox([SecretBox.generate_key()]).encrypt("x" * 20)
    with pytest.raises(ValueError):
        SecretBox([SecretBox.generate_key()]).decrypt(stored)
    with pytest.raises(ValueError):
        SecretBox([SecretBox.generate_key()]).decrypt("plaintext-value")
