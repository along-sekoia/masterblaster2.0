"""Normalization primitives (SS4). Ported unchanged from MasterBlaster 1.x common/normalize.py @ 568a6d1.

This is the module SS12 means by "tests on the
normalization layer specifically -- that's where correctness actually lives."

Every function here is pure and has no I/O, which is what makes it unit-testable in
isolation from Postgres, EDR APIs, or Graph.
"""

from __future__ import annotations

import ipaddress
import re

# ---------------------------------------------------------------------------
# Path normalization
#
# Without this, first_seen/last_seen keyed on raw paths never converges: every user's
# home directory, every versioned install dir, and every temp GUID folder looks unique.
# ---------------------------------------------------------------------------

_WINDOWS_USER_PROFILE_RE = re.compile(r"(?i)^([a-z]:\\Users\\)[^\\]+(\\|$)")
_UNIX_HOME_RE = re.compile(r"^(/(?:home|Users)/)[^/]+(/|$)")
_GUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_VERSION_DIR_RE = re.compile(r"(?i)(\\|/)v?\d+(\.\d+){1,3}(\\|/)")
# Excludes '<' so this never re-matches a placeholder a prior substitution already left
# behind (e.g. "<guid>" is 6 characters, which would otherwise satisfy {6,} again).
_TEMP_RANDOM_RE = re.compile(r"(?i)(\\Temp\\)[^\\<]{6,}(\\|$)")


def normalize_path(raw_path: str) -> str:
    """Collapse user-specific and instance-specific path segments so that the same
    application, run by different users or in different versions/temp locations,
    converges to one fact row instead of N spurious "new" ones."""
    if not raw_path:
        return raw_path

    path = raw_path.strip()
    # Case-fold the drive letter only; leave the rest of the casing alone since some
    # sensors preserve real casing that's useful for display.
    path = _WINDOWS_USER_PROFILE_RE.sub(lambda m: m.group(1) + "<user>" + m.group(2), path)
    path = _UNIX_HOME_RE.sub(lambda m: m.group(1) + "<user>" + m.group(2), path)
    path = _GUID_RE.sub("<guid>", path)
    path = _TEMP_RANDOM_RE.sub(lambda m: m.group(1) + "<tmp>" + m.group(2), path)

    # Version-numbered directories can appear more than once (e.g. nested SDK dirs) --
    # substitute repeatedly rather than once.
    prev = None
    while prev != path:
        prev = path
        path = _VERSION_DIR_RE.sub(lambda m: m.group(1) + "<ver>" + m.group(3), path)

    return path


# ---------------------------------------------------------------------------
# User agent normalization
#
# Parse to family + major version only. Chrome ships a new major every ~4 weeks; keying
# facts on the full UA string means every account looks "new" every release.
# ---------------------------------------------------------------------------

# Order matters: check non-browser / legacy-auth signatures before generic browser tokens,
# since some of them (e.g. BAV2ROPC) get appended alongside a normal-looking UA fragment.
_UA_RULES: list[tuple[str, re.Pattern]] = [
    ("bav2ropc", re.compile(r"(?i)BAV2ROPC")),
    ("python-requests", re.compile(r"(?i)python-requests/(\d+)")),
    ("curl", re.compile(r"(?i)curl/(\d+)")),
    ("go-http-client", re.compile(r"(?i)Go-http-client/(\d+)")),
    ("axios", re.compile(r"(?i)axios/(\d+)")),
    ("powershell", re.compile(r"(?i)(?:PowerShell|WinHTTP)/?(\d+)?")),
    ("edge", re.compile(r"(?i)Edg(?:e|A|iOS)?/(\d+)")),
    ("chrome", re.compile(r"(?i)Chrome/(\d+)")),
    ("firefox", re.compile(r"(?i)Firefox/(\d+)")),
    ("safari", re.compile(r"(?i)Version/(\d+).+Safari/")),
    ("trident", re.compile(r"(?i)Trident/(\d+)")),
    ("msie", re.compile(r"(?i)MSIE (\d+)")),
]

NON_BROWSER_UA_FAMILIES = {
    "bav2ropc",
    "python-requests",
    "curl",
    "go-http-client",
    "axios",
    "powershell",
}

LEGACY_UA_FAMILIES = {"trident", "msie", "bav2ropc"}


def parse_user_agent(raw_ua: str | None) -> tuple[str, str]:
    """Returns (family, major_version). major_version is '' when not parseable.
    Empty/malformed input normalizes to family 'empty' or 'unknown' -- both are
    themselves signal per SS7, not noise to discard."""
    if raw_ua is None:
        return ("empty", "")
    ua = raw_ua.strip()
    if not ua:
        return ("empty", "")

    for family, pattern in _UA_RULES:
        m = pattern.search(ua)
        if m:
            major = m.group(1) if m.groups() and m.group(1) else ""
            return (family, major)

    return ("unknown", "")


def is_scripting_or_legacy_ua(family: str) -> bool:
    return family in NON_BROWSER_UA_FAMILIES or family in LEGACY_UA_FAMILIES


# ---------------------------------------------------------------------------
# Network classification
# ---------------------------------------------------------------------------

EPHEMERAL_PORT_RANGE = range(49152, 65536)


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_private_address(addr: str) -> bool:
    """RFC1918 + loopback + link-local => 'internal'.

    Deliberately narrower than ipaddress.IPv4Address.is_private, which also swallows
    RFC5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as
    "reserved" -- those are publicly-routable-shaped example addresses and SS7 asks
    specifically for RFC1918, not "anything non-global".
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        # Hostnames or malformed addresses: treat as private/unknown rather than
        # accidentally flagging a host as internet-exposed on bad data.
        return True
    if ip.is_loopback or ip.is_link_local:
        return True
    if ip.version == 4:
        return any(ip in net for net in _RFC1918_NETS)
    return ip.is_private  # IPv6 ULA (fc00::/7) etc. -- no RFC1918 equivalent to narrow to


def is_ephemeral_port(port: int) -> bool:
    return port in EPHEMERAL_PORT_RANGE


def is_wildcard_bind(bind_addr: str) -> bool:
    return bind_addr in ("0.0.0.0", "::", "*")  # noqa: S104 - classifying a bind address, not binding


# ---------------------------------------------------------------------------
# Fidelity
# ---------------------------------------------------------------------------


def process_fidelity(parent_path: str | None) -> tuple[str, str]:
    """Returns (fidelity_tier, parent_path_for_storage).

    A sensor that omits parent process must not generate a fleet-wide wave of spurious
    "new" facts (SS4) -- so absent-parent rows fall back to key (host, image_path) via
    the '' sentinel, tagged 'partial' rather than colliding with or shadowing full rows.
    """
    if parent_path:
        return ("full", parent_path)
    return ("partial", "")
