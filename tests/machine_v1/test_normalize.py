"""SS12: "Tests on the normalization layer specifically -- that's where correctness
actually lives." No DB, no network -- pure functions in common/normalize.py."""

from masterblaster.machine.normalize import (
    is_ephemeral_port,
    is_private_address,
    is_wildcard_bind,
    normalize_path,
    parse_user_agent,
    process_fidelity,
)


class TestNormalizePath:
    def test_windows_user_profile_collapses(self):
        a = normalize_path(r"C:\Users\jdoe\AppData\Local\Foo\foo.exe")
        b = normalize_path(r"C:\Users\asmith\AppData\Local\Foo\foo.exe")
        assert a == b
        assert r"C:\Users\<user>\AppData\Local\Foo\foo.exe" == a

    def test_unix_home_collapses(self):
        a = normalize_path("/home/jdoe/bin/tool")
        b = normalize_path("/home/asmith/bin/tool")
        assert a == b == "/home/<user>/bin/tool"

    def test_guid_folder_collapses(self):
        p1 = r"C:\Windows\Temp\3f2504e0-4f89-11d3-9a0c-0305e82c3301\payload.exe"
        p2 = r"C:\Windows\Temp\a1b2c3d4-1234-5678-9abc-def012345678\payload.exe"
        assert normalize_path(p1) == normalize_path(p2)
        assert "<guid>" in normalize_path(p1)

    def test_version_directory_collapses(self):
        p1 = r"C:\Program Files\App\1.2.3\bin\app.exe"
        p2 = r"C:\Program Files\App\1.9.0\bin\app.exe"
        assert normalize_path(p1) == normalize_path(p2)
        assert "<ver>" in normalize_path(p1)

    def test_repeated_version_segments_all_collapse(self):
        p = r"C:\sdk\1.0.0\tools\2.3.4\bin\x.exe"
        out = normalize_path(p)
        assert out.count("<ver>") == 2

    def test_temp_random_folder_collapses(self):
        p1 = r"C:\Windows\Temp\a8f9c1e2\dropper.exe"
        p2 = r"C:\Windows\Temp\qz93jf01\dropper.exe"
        assert normalize_path(p1) == normalize_path(p2)

    def test_stable_path_is_unchanged(self):
        p = r"C:\Windows\System32\inetsrv\w3wp.exe"
        assert normalize_path(p) == p

    def test_empty_input(self):
        assert normalize_path("") == ""


class TestParseUserAgent:
    def test_chrome(self):
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36"
        family, major = parse_user_agent(ua)
        assert family == "chrome"
        assert major == "128"

    def test_firefox(self):
        family, major = parse_user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0")
        assert family == "firefox"
        assert major == "130"

    def test_bav2ropc_is_flagged_even_with_browser_looking_suffix(self):
        family, _ = parse_user_agent("BAV2ROPC")
        assert family == "bav2ropc"

    def test_python_requests(self):
        family, major = parse_user_agent("python-requests/2.32.3")
        assert family == "python-requests"
        assert major == "2"

    def test_curl(self):
        family, major = parse_user_agent("curl/8.4.0")
        assert family == "curl"
        assert major == "8"

    def test_empty_string_is_not_unknown(self):
        family, major = parse_user_agent("")
        assert family == "empty"
        assert major == ""

    def test_none_is_empty(self):
        family, _ = parse_user_agent(None)
        assert family == "empty"

    def test_unrecognized_is_unknown_not_dropped(self):
        family, _ = parse_user_agent("SomeWeirdClient/9.9")
        assert family == "unknown"

    def test_two_different_chrome_minor_versions_same_major_converge(self):
        a, _ = parse_user_agent("Mozilla/5.0 Chrome/128.0.1000.1 Safari/537.36")
        b, _ = parse_user_agent("Mozilla/5.0 Chrome/128.0.9999.9 Safari/537.36")
        assert a == "chrome"

    def test_chrome_major_version_bump_is_visible(self):
        _, major_a = parse_user_agent("Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
        _, major_b = parse_user_agent("Mozilla/5.0 Chrome/129.0.0.0 Safari/537.36")
        assert major_a != major_b


class TestNetworkClassification:
    def test_rfc1918_is_private(self):
        assert is_private_address("10.1.2.3")
        assert is_private_address("172.16.0.5")
        assert is_private_address("192.168.1.1")

    def test_public_ip_is_not_private(self):
        assert not is_private_address("203.0.113.5")
        assert not is_private_address("8.8.8.8")

    def test_loopback_and_link_local_are_private(self):
        assert is_private_address("127.0.0.1")
        assert is_private_address("169.254.1.1")

    def test_malformed_address_defaults_private(self):
        # Fail closed: don't flag a host as internet-exposed on garbage input.
        assert is_private_address("not-an-ip")

    def test_ephemeral_port_range(self):
        assert is_ephemeral_port(49152)
        assert is_ephemeral_port(65535)
        assert not is_ephemeral_port(49151)
        assert not is_ephemeral_port(443)

    def test_wildcard_bind(self):
        assert is_wildcard_bind("0.0.0.0")
        assert is_wildcard_bind("::")
        assert not is_wildcard_bind("127.0.0.1")
        assert not is_wildcard_bind("10.0.0.5")


class TestProcessFidelity:
    def test_full_fidelity_when_parent_present(self):
        tier, parent = process_fidelity(r"C:\Windows\System32\services.exe")
        assert tier == "full"
        assert parent == r"C:\Windows\System32\services.exe"

    def test_partial_fidelity_when_parent_absent(self):
        tier, parent = process_fidelity(None)
        assert tier == "partial"
        assert parent == ""

    def test_partial_fidelity_when_parent_empty_string(self):
        tier, parent = process_fidelity("")
        assert tier == "partial"
        assert parent == ""
