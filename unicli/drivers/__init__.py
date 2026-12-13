"""Vendor drivers. See base.py for the interface."""

from __future__ import annotations

from .base import ACTIONS, CAPABILITIES, Driver, port_status
from .omada_eap import OmadaEAPDriver
from .opnsense import OPNsenseDriver
from .unifi import UniFiDriver

REGISTRY: dict[str, type[Driver]] = {d.name: d for d in (UniFiDriver, OPNsenseDriver, OmadaEAPDriver)}
DEFAULT = "unifi"

__all__ = ["ACTIONS", "CAPABILITIES", "DEFAULT", "Driver", "REGISTRY", "port_status"]
