"""SIEM connectors — the ONLY place that knows about a specific SIEM.

Everything else in MasterBlaster uses the interfaces in ``base`` and obtains a connector from ``registry``.
See docs/CONNECTORS.md.
"""
from .base import Capability, Connector, Customer, ProvisioningDisabled  # noqa: F401
from .registry import available, create, register  # noqa: F401
