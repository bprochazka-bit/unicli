"""UniCLI terminal user interface: `unicli tui [DEVICE]`.

A live front-panel view of a switch plus editors for everything the CLI can
change, in tabs: Ports, VLANs, Device, Security, Devices, Stats, Events.
Standard library only (curses).  Works with the service (polls the control
socket) and on demand (runs the controller in-process; devices keep
informing it while the TUI is open).
"""

from .app import TUI, run
from .common import fmt_rate, sparkline
from .model import Model, Poller

__all__ = ["TUI", "run", "Model", "Poller", "fmt_rate", "sparkline"]
