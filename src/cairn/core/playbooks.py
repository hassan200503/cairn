"""Cited recovery playbooks for known blockers.

Every playbook names the source or hardware finding that justifies it (repo
rule 2). A blocker that matches no playbook stays ``UNKNOWN``: the mind reports
it and never invents a recovery step.

Text inputs come from device output and tool errors, so they are untrusted
(rule 8): this module only pattern-matches them and never executes them.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Remedy:
    """A cited, bounded next action for one blocker class."""

    code: str
    title: str
    summary: str
    steps: tuple[str, ...]
    citations: tuple[str, ...]
    retryable: bool
    route: str
    automatic: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "title": self.title,
            "summary": self.summary,
            "steps": list(self.steps),
            "citations": list(self.citations),
            "retryable": self.retryable,
            "route": self.route,
            "automatic": self.automatic,
        }


ERASE_USERDATA_UNSUPPORTED: Remedy = Remedy(
    code="ERASE_USERDATA_UNSUPPORTED",
    title="Use the device's own recovery factory reset",
    summary=(
        "This firmware rejects the Download-Mode erase-userdata command (0x64/0x07) "
        "with a NACK. The erase did not run. Do not retry the same command."
    ),
    steps=(
        "Power the phone off (hold Power until the screen goes blank).",
        (
            "Hold Volume Up + Power until the Samsung logo appears, then release "
            "Power and keep holding Volume Up until the recovery menu opens."
        ),
        (
            "Use Volume Down to select 'Wipe data/factory reset' and press Power, "
            "then confirm the factory data reset."
        ),
        "Select 'Reboot system now' after the wipe completes.",
        (
            "If the recovery menu has no factory-reset option, run "
            "`cairn samsung rescue` to build a cited stock-recovery reflash or "
            "sparse-userdata plan; real writes still need the normal gates."
        ),
        (
            "If the phone asks for the previously synced Google or Samsung account, "
            "stop: that is FRP and Cairn never bypasses it (hard rule 5)."
        ),
    ),
    citations=("HF-0006",),
    retryable=False,
    route="recovery-wipe",
    automatic=False,
)

TRANSFER_BUDGET_EXCEEDED: Remedy = Remedy(
    code="TRANSFER_BUDGET_EXCEEDED",
    title="Stop the oversized Heimdall transfer and use the cited route",
    summary=(
        "The Loke download session allows about three transfer sequences (~90 MiB) "
        "per entry. A larger image cannot pass through Heimdall."
    ),
    steps=(
        "Do not retry this partition through Heimdall; it will fail at the same sequence.",
        "Route userdata to the device recovery factory reset (HF-0003).",
        "Route other oversized images (for example super) to the vendor tool.",
    ),
    citations=("HF-0003",),
    retryable=False,
    route="vendor-tool",
    automatic=False,
)

SAMSUNG_DRIVER_REPAIR_REQUIRED: Remedy = Remedy(
    code="SAMSUNG_DRIVER_REPAIR_REQUIRED",
    title="Rebind the Samsung Download-Mode interface to WinUSB",
    summary=(
        "Heimdall cannot open the Download-Mode interface until Windows binds "
        "WinUSB to the composite USB device."
    ),
    steps=(
        "Keep the phone connected in Download Mode.",
        "Click Approve again and confirm the Windows UAC prompt.",
        "If the rebind still fails, run Zadig once with WinUSB on 04E8:685D.",
    ),
    citations=("HF-0005",),
    retryable=True,
    route="host-driver",
    automatic=False,
)

SAMSUNG_DEVICE_NOT_PRESENT: Remedy = Remedy(
    code="SAMSUNG_DEVICE_NOT_PRESENT",
    title="Reconnect the phone in Download Mode",
    summary="No Samsung Download-Mode USB device (04E8:685D) is present on the host.",
    steps=(
        "Power the phone off, then hold Volume Down + Volume Up and connect USB.",
        "Press Volume Up at the warning screen to enter Download Mode.",
        "Return to Cairn and run the detection scan again.",
    ),
    citations=("HF-0001", "HF-0005"),
    retryable=True,
    route="device-presence",
    automatic=False,
)

PROVIDER_UNAVAILABLE: Remedy = Remedy(
    code="PROVIDER_UNAVAILABLE",
    title="Continue with the deterministic simulation rehearsal",
    summary=(
        "The advisory model provider failed or timed out. The model is advisory, "
        "so the flow can continue with deterministic evidence through the same gates."
    ),
    steps=(
        "Use the deterministic simulation fallback for this attempt.",
        "Fix the provider configuration only if a live model is required.",
        "Keep the real write behind the normal operator approval gates.",
    ),
    citations=("ADR-060",),
    retryable=True,
    route="deterministic-fallback",
    automatic=True,
)

_BY_CODE: dict[str, Remedy] = {
    remedy.code: remedy
    for remedy in (
        ERASE_USERDATA_UNSUPPORTED,
        TRANSFER_BUDGET_EXCEEDED,
        SAMSUNG_DRIVER_REPAIR_REQUIRED,
        SAMSUNG_DEVICE_NOT_PRESENT,
        PROVIDER_UNAVAILABLE,
    )
}


def remedy_by_code(code: str) -> Remedy | None:
    return _BY_CODE.get(code)


def resolve_blocker(message: str, *, status: int | None = None) -> Remedy | None:
    """Match untrusted tool/device error text to a cited playbook.

    Precedence is most-specific first. ``None`` means the blocker is uncited;
    callers must label it ``UNKNOWN`` and not invent a remedy.
    """
    text = str(message or "").lower()
    if any(
        token in text
        for token in (
            "erase_userdata_unsupported",
            "failed to receive erase userdata response",
            "erase variant ",
            "type=0xffffffff",
        )
    ):
        return ERASE_USERDATA_UNSUPPORTED
    if any(
        token in text
        for token in (
            "transfer_budget_exceeded",
            "sequence budget",
            "session budget",
            "part send timeout seq",
            "hf-0003",
        )
    ):
        return TRANSFER_BUDGET_EXCEEDED
    if any(
        token in text
        for token in (
            "winusb rebind failed",
            "winusb is not bound",
            "winusb driver",
            "samsung usb driver precondition failed",
            "libusb error -12",
            "e000022f",
            "-536870353",
        )
    ):
        return SAMSUNG_DRIVER_REPAIR_REQUIRED
    if any(
        token in text
        for token in (
            "no samsung download mode usb device",
            "device not found",
            "no device",
        )
    ):
        return SAMSUNG_DEVICE_NOT_PRESENT
    if any(
        token in text
        for token in (
            "provider request timed out",
            "provider error",
            "model provider",
        )
    ) or (status == 504 and "timed out" in text):
        return PROVIDER_UNAVAILABLE
    return None
