from masterblaster.machine.canonical import LogonType, decode_logon_types, logon_types_imply_cached_credential


class TestLogonTypeBitmask:
    def test_single_bit_roundtrips(self):
        bits = LogonType.INTERACTIVE.bit
        assert decode_logon_types(bits) == ["INTERACTIVE"]

    def test_multiple_bits_all_decode(self):
        bits = LogonType.INTERACTIVE.bit | LogonType.NETWORK.bit
        decoded = set(decode_logon_types(bits))
        assert decoded == {"INTERACTIVE", "NETWORK"}

    def test_zero_bits_decode_to_empty(self):
        assert decode_logon_types(0) == []

    def test_network_logon_does_not_imply_cached_credential(self):
        assert not logon_types_imply_cached_credential(LogonType.NETWORK.bit)

    def test_interactive_implies_cached_credential(self):
        assert logon_types_imply_cached_credential(LogonType.INTERACTIVE.bit)

    def test_remote_interactive_implies_cached_credential(self):
        assert logon_types_imply_cached_credential(LogonType.REMOTE_INTERACTIVE.bit)

    def test_mixed_bits_true_if_any_implies(self):
        bits = LogonType.NETWORK.bit | LogonType.REMOTE_INTERACTIVE.bit
        assert logon_types_imply_cached_credential(bits)

    def test_or_accumulation_is_idempotent(self):
        # SS5: logon_types = existing | new -- OR-ing the same bit twice is a no-op.
        bits = LogonType.SERVICE.bit
        assert (bits | LogonType.SERVICE.bit) == bits
