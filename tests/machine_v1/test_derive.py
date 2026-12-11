from masterblaster.machine.derive import derive_exposure, derive_role


class TestDeriveRole:
    def test_web_server(self):
        assert derive_role({"w3wp.exe"}, {443}) == "web_server"

    def test_database_server(self):
        assert derive_role({"sqlservr.exe"}, {1433}) == "database_server"

    def test_domain_controller_by_process(self):
        assert derive_role({"lsass.exe", "ntdsutil.exe"}, set()) == "domain_controller"

    def test_domain_controller_by_listener_ports(self):
        assert derive_role(set(), {389, 636}) == "domain_controller"

    def test_single_dc_port_is_not_enough(self):
        # One overlapping port (e.g. just 389) isn't distinctive enough on its own.
        assert derive_role(set(), {389}) != "domain_controller"

    def test_hypervisor(self):
        assert derive_role({"vmms.exe", "vmwp.exe"}, set()) == "hypervisor"

    def test_workstation(self):
        assert derive_role({"outlook.exe", "chrome.exe"}, set()) == "workstation"

    def test_dev(self):
        assert derive_role({"git.exe", "docker.exe"}, set()) == "dev"

    def test_dc_takes_priority_over_web(self):
        # A host running both IIS and lsass (unusual, but should still flag as DC --
        # the more specific/sensitive role wins).
        assert derive_role({"w3wp.exe", "lsass.exe", "ntdsutil.exe"}, set()) == "domain_controller"

    def test_unknown_when_nothing_matches(self):
        assert derive_role({"totally_unrecognized_binary.exe"}, set()) == "unknown"


class TestDeriveExposure:
    def test_no_listeners_is_unknown(self):
        assert derive_exposure([]) == "unknown"

    def test_internal_only_listener(self):
        listeners = [{"bind_addr": "10.0.0.5", "port": 443, "external_peer_seen": False}]
        assert derive_exposure(listeners) == "internal"

    def test_external_peer_makes_it_public(self):
        listeners = [{"bind_addr": "0.0.0.0", "port": 443, "external_peer_seen": True}]
        assert derive_exposure(listeners) == "public"

    def test_one_public_listener_among_many_internal_is_still_public(self):
        listeners = [
            {"bind_addr": "10.0.0.5", "port": 8080, "external_peer_seen": False},
            {"bind_addr": "0.0.0.0", "port": 443, "external_peer_seen": True},
        ]
        assert derive_exposure(listeners) == "public"
