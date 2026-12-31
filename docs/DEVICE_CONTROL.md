# Operator-Gated Device Control

`cairn control` changes a connected device's state through adb or fastboot.
Every action is an explicit argv command with no shell, a scrubbed environment,
and a timeout. The exact operator confirmation phrase is:

```text
I AUTHORIZE CAIRN DEVICE CONTROL
```

Without that exact phrase, the command refuses before it touches any tool.

## Actions

| Action | Transport | Command | Notes |
|---|---|---|---|
| `reboot`, `boot` | adb | `adb -s SERIAL reboot` | Requires authorized USB debugging |
| `recovery` | adb / fastboot | `reboot recovery` | Device must support the target |
| `bootloader` | adb / fastboot | `reboot bootloader` | Fastboot mode |
| `download` | adb | `adb -s SERIAL reboot download` | Enters Samsung Download mode from booted Android |
| `power-off` | adb | `adb -s SERIAL reboot -p` | Requires authorized USB debugging |
| `power-on` | none | refused | A fully off phone cannot be powered on over USB; use the power button |

Fastboot cannot enter Samsung Download mode, power off, or power on with
standard commands. A phone in Samsung Download mode must exit with its physical
key combination (for example hold Volume Down + Power); there is no standard
USB reboot command in that mode. These limits fail closed with a blocker and a
remedy.

```console
uv run cairn control --action download --confirm "I AUTHORIZE CAIRN DEVICE CONTROL"
uv run cairn control --action bootloader --transport fastboot --confirm "I AUTHORIZE CAIRN DEVICE CONTROL"
uv run cairn control --action power-off --serial <serial> --confirm "I AUTHORIZE CAIRN DEVICE CONTROL" --json
```

The agent tool `device_control` is a write-kind tool. It is refused unless the
session context contains `control_authorized=true` and the exact
`control_confirmation` from the operator. Model arguments cannot set the
confirmation, grant authorization, or choose a confirmation phrase.

## Shared safety boundary

Device control is state-changing, not read-only. It does not flash, erase,
unlock, or bypass authentication. Flashing still uses the existing gated safety
engine, approval binding, journal, and recovery checks. Current real verification:
CLI refusal without confirmation and the honest `power-on` refusal are tested;
unit tests use a fake runner for the exact adb/fastboot argv. A live reboot was
not issued during development, and the connected phone was in Download mode,
where adb control is not available.
