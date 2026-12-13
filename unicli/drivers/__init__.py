"""Vendor drivers. See base.py for the interface."""

from __future__ import annotations

from .base import ACTIONS, CAPABILITIES, Driver, port_status
from .unifi import UniFiDriver

REGISTRY: dict[str, type[Driver]] = {d.name: d for d in (UniFiDriver,)}
DEFAULT = "unifi"

__all__ = ["ACTIONS", "CAPABILITIES", "DEFAULT", "Driver", "REGISTRY", "port_status"]
