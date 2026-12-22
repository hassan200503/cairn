"""PyInstaller entry point: the console script plus the simulator dispatcher."""

import sys

from cairn.sim.invocation import SIMULATOR_FLAG


def entry() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == SIMULATOR_FLAG:
        from cairn.sim.fastboot_sim import main as simulator_main

        return simulator_main(sys.argv[2:])

    from cairn.cli import main

    return main()


if __name__ == "__main__":
    raise SystemExit(entry())
