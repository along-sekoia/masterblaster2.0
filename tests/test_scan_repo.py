import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_scanner():
    spec = importlib.util.spec_from_file_location("scan_repo", ROOT / "scripts" / "scan_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_scanner_flags_secrets_and_denylisted_terms(tmp_path, monkeypatch, capsys):
    scan = _load_scanner()
    (tmp_path / "leak.py").write_text('API_KEY = "abcd1234efgh5678ijkl9012"\nnote = "Contoso Holdings rocks"\n')
    (tmp_path / "ok.md").write_text('export SEKOIA_API_KEY="your_api_key_here"\n')
    (tmp_path / ".scan-denylist.txt").write_text("# customers\nContoso Holdings\n")
    (tmp_path / "files.txt").write_text("leak.py\nok.md\n")
    monkeypatch.setattr(scan, "ROOT", tmp_path)
    monkeypatch.setattr(scan, "DENYLIST", tmp_path / ".scan-denylist.txt")
    assert scan.main(["--files", str(tmp_path / "files.txt")]) == 1
    out = capsys.readouterr().out
    assert "SECRET  leak.py:1" in out and "DENY    leak.py:2" in out
    assert "ok.md" not in out
    assert "abcd1234" not in out and "Contoso" not in out   # never echoes the matched value


def test_scanner_passes_clean_tree(tmp_path, monkeypatch):
    scan = _load_scanner()
    (tmp_path / "a.py").write_text("print('hello')\n")
    (tmp_path / "files.txt").write_text("a.py\n")
    monkeypatch.setattr(scan, "ROOT", tmp_path)
    monkeypatch.setattr(scan, "DENYLIST", tmp_path / "missing.txt")
    assert scan.main(["--files", str(tmp_path / "files.txt")]) == 0
