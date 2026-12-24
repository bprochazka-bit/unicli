"""Vendor drivers. See base.py for the interface."""

from __future__ import annotations

from .base import ACTIONS, CAPABILITIES, Driver, port_status
from .easysmart import EasySmartDriver
from .glkvm import GLKVMDriver
from .omada_eap import OmadaEAPDriver
from .opnsense import OPNsenseDriver
from .rtlplayground import RTLPlaygroundDriver
from .tapo import TapoDriver
from .unifi import UniFiDriver

REGISTRY: dict[str, type[Driver]] = {d.name: d for d in (UniFiDriver, OPNsenseDriver, OmadaEAPDriver, EasySmartDriver,
                                                RTLPlaygroundDriver, TapoDriver, GLKVMDriver)}
DEFAULT = "unifi"

__all__ = ["ACTIONS", "CAPABILITIES", "DEFAULT", "Driver", "REGISTRY", "port_status"]
