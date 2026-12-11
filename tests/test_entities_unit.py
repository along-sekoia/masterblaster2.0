from masterblaster.core.entities import aliases_for, canonical_for


def forms(entity_type, value):
    return {(a.alias_type, a.value_norm) for a in aliases_for(entity_type, value)}


def test_host_forms():
    assert forms("host", "FS01.Corp.Local.") == {("fqdn", "fs01.corp.local"), ("hostname", "fs01")}
    assert forms("host", "FS01") == {("hostname", "fs01")}
    assert forms("host", "10.0.0.5") == {("ip", "10.0.0.5")}
    assert forms("host", "2001:DB8::1") == {("ip", "2001:db8::1")}
    assert canonical_for("host", aliases_for("host", "fs01.corp.local")) == "fs01.corp.local"
    assert canonical_for("host", aliases_for("host", "FS01")) == "fs01"


def test_identity_forms():
    assert forms("identity", "CORP\\JDoe") == {("domain_sam", "corp\\jdoe"), ("sam", "jdoe")}
    assert forms("identity", "J.Doe@Corp.com") == {("upn", "j.doe@corp.com")}
    assert forms("identity", "S-1-5-21-1-2-3-1104") == {("sid", "S-1-5-21-1-2-3-1104")}
    assert forms("identity", "6f0a3c2e-1b2c-4d5e-8f90-123456789abc") == {
        ("object_id", "6f0a3c2e-1b2c-4d5e-8f90-123456789abc")}
    assert canonical_for("identity", aliases_for("identity", "j.doe@corp.com")) == "j.doe@corp.com"


def test_application_forms():
    assert forms("application", "AnyDesk") == {("app_name", "anydesk"), ("process_name", "anydesk.exe")}
    assert forms("application", "TeamViewer.exe") == {("app_name", "teamviewer"), ("process_name", "teamviewer.exe")}
    assert forms("application", "HP One Agent") == {("app_name", "hp one agent")}
    assert forms("application", r"C:\Program Files\AnyDesk\AnyDesk.exe") == {
        ("path", r"c:\program files\anydesk\anydesk.exe"), ("process_name", "anydesk.exe"), ("app_name", "anydesk")}
    assert forms("application", "A" * 64) == {("hash", "a" * 64)}


def test_empty_values():
    assert aliases_for("host", "  ") == []
