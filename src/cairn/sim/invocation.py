"""Launch details for the transcript fastboot simulator.

Source checkouts run the simulator as ``python -m cairn.sim.fastboot_sim``.
A PyInstaller build has no ``-m`` path, so the bundled executable dispatches a
hidden argv flag to the same ``main`` function instead.
"""

from __future__ import annotations

import sys

SIMULATOR_FLAG = "--cairn-fastboot-sim"


def fastboot_simulator_prefix() -> tuple[str, ...]:
    """Return the argv prefix that runs the transcript fastboot simulator."""
    if getattr(sys, "frozen", False):
        return (sys.executable, SIMULATOR_FLAG)
    return (sys.executable, "-m", "cairn.sim.fastboot_sim")
