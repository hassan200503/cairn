"""Failure classifier for Heimdall / Samsung Download-Mode output.

A raw Heimdall log is long, interleaved with progress noise, and its tail often
hides the actual cause. The classifier maps the observed output shapes to a
stable code, a short summary, the next safe action, and the hardware finding
that justifies it (repo rule 2: no source means UNKNOWN).

The patterns come from the real A06 journals (HF-0002, HF-0003) and the driver
finding HF-0005. Log text is untrusted device/host output (repo rule 8): it is
only matched, never executed, and no matched text is echoed as a command.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_UPLOADED_RE: Final = re.compile(r"^([a-z0-9_]{1,64}) upload successful\s*$", re.MULTILINE)
_SEQ_TIMEOUT_RE: Final = re.compile(r"part send timeout seq (\d+) part (\d+)")
_RAW_IN_PROBE_RE: Final = re.compile(r"raw IN probe after missing end-confirm \(seq (\d+)\)")

# Order matters: the most specific and most actionable pattern wins.
_DRIVER_RE: Final = re.compile(r"libusb error -12|WinUSB driver|claiming interface failed", re.I)
_DETECT_RE: Final = re.compile(r"Failed to detect device|Device not found|not detect", re.I)
_BEGIN_RE: Final = re.compile(
    r"Failed to confirm beginning of file transfer|Failed to initialise file transfer|"
    r"Failed to begin file transfer|failed the session begin",
    re.I,
)
_SIZE_RE: Final = re.compile(r"size check|file size is too large|file is too large", re.I)
_END_RE: Final = re.compile(
    r"Failed to confirm end of file transfer|End-of-transfer confirm missing|"
    r"End-of-sequence confirm missing",
    re.I,
)
_BULK_TIMEOUT_RE: Final = re.compile(r"bulk send failed, libusb error -7|part send timeout", re.I)
_ERASE_NACK_RE: Final = re.compile(
    r"Failed to receive erase userdata response|"
    r"erase variant \d+ raw response: .* type=0x[fF]{8}",
    re.I,
)

ROUTE_HEIMDALL: Final = "heimdall"
ROUTE_RECOVERY_WIPE: Final = "recovery-wipe"
ROUTE_VENDOR_TOOL: Final = "vendor-tool"


@dataclass(frozen=True, slots=True)
class HeimdallDiagnosis:
    """Structured cause of a Heimdall run (or ``OK`` for a clean success)."""

    code: str
    summary: str
    remediation: str
    citations: tuple[str, ...]
    retryable: bool
    uploaded_partitions: tuple[str, ...]
    route: str | None = None

    @property
    def ok(self) -> bool:
        return self.code == "OK"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "summary": self.summary,
            "remediation": self.remediation,
            "citations": list(self.citations),
            "retryable": self.retryable,
            "uploaded_partitions": list(self.uploaded_partitions),
            "route": self.route,
        }


def parse_uploaded_partitions(output: str) -> tuple[str, ...]:
    """Partition names Heimdall printed as ``<name> upload successful``."""
    return tuple(sorted(set(_UPLOADED_RE.findall(output))))


def classify_heimdall_output(
    output: str,
    *,
    exit_code: int = 1,
    partition: str | None = None,
    max_sequences_per_session: int = 3,
) -> HeimdallDiagnosis:
    """Classify a Heimdall flash result.

    ``max_sequences_per_session`` defaults to the HF-0003 Loke budget; a
    per-partition sequence timeout above it is diagnosed as the device's
    transfer cap, not as a transient timeout.
    """
    uploaded = parse_uploaded_partitions(output)
    if exit_code == 0 and partition is not None and f"{partition} upload successful" in output:
        return HeimdallDiagnosis(
            code="OK",
            summary=f"partition {partition!r} uploaded and the session exited cleanly",
            remediation="none needed",
            citations=("HF-0002",),
            retryable=False,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    seq_match = _SEQ_TIMEOUT_RE.search(output)
    if seq_match is not None:
        seq = int(seq_match.group(1))
        if seq > max_sequences_per_session:
            return HeimdallDiagnosis(
                code="TRANSFER_BUDGET_EXCEEDED",
                summary=(
                    f"sequence {seq} exceeded the measured "
                    f"{max_sequences_per_session}-sequence (~90 MiB) Loke session budget"
                    + (f" while writing {partition!r}" if partition else "")
                ),
                remediation=(
                    "stop retrying this partition through Heimdall; route it per HF-0003 "
                    "(userdata: recovery factory reset; other images: vendor "
                    "emergency-recovery tool) or exclude it with --skip-partition"
                ),
                citations=("HF-0003",),
                retryable=False,
                uploaded_partitions=uploaded,
                route=ROUTE_RECOVERY_WIPE if partition == "userdata" else ROUTE_VENDOR_TOOL,
            )
        return HeimdallDiagnosis(
            code="TRANSFER_PART_TIMEOUT",
            summary=(
                f"part send timeout at sequence {seq}"
                + (f" while writing {partition!r}" if partition else "")
                + "; the device stopped accepting parts"
            ),
            remediation=(
                "power-cycle into a fresh Download-Mode entry and retry one partition per "
                "session with --stop-after 1 (HF-0002/HF-0003)"
            ),
            citations=("HF-0002", "HF-0003"),
            retryable=True,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    if re.search(r"Protocol initialisation failed", output, re.I):
        return HeimdallDiagnosis(
            code="PROTOCOL_INIT_FAILED",
            summary="Heimdall could not initialise the Odin protocol with the device",
            remediation=(
                "power-cycle into a fresh Download-Mode entry, confirm the WinUSB driver "
                "binding (HF-0005), and retry (HF-0002)"
            ),
            citations=("HF-0005", "HF-0002"),
            retryable=True,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    if _DRIVER_RE.search(output):
        return HeimdallDiagnosis(
            code="HEIMDALL_DRIVER_UNBOUND",
            summary="the Samsung Download-Mode interface is not bound to WinUSB",
            remediation=(
                "bind the SAMSUNG USB device (04E8:685D) to WinUSB with Zadig, then retry "
                "(HF-0005); restore the Samsung driver before using vendor tools"
            ),
            citations=("HF-0005",),
            retryable=True,
            uploaded_partitions=uploaded,
        )

    if _DETECT_RE.search(output):
        return HeimdallDiagnosis(
            code="DEVICE_NOT_DETECTED",
            summary="no Samsung Download-Mode device was detected",
            remediation="check the cable and put the phone into Download Mode, then retry",
            citations=("HF-0001",),
            retryable=True,
            uploaded_partitions=uploaded,
        )

    if _SIZE_RE.search(output):
        return HeimdallDiagnosis(
            code="SIZE_CHECK_OVERFLOW",
            summary="Heimdall's own file-vs-partition size check rejected the image",
            remediation=(
                "use the pinned v2.1.0 with --skip-size-check; Cairn performs the exact "
                "integer fit check itself (HF-0002)"
            ),
            citations=("HF-0002",),
            retryable=True,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    if _BEGIN_RE.search(output):
        return HeimdallDiagnosis(
            code="SESSION_REJECTED",
            summary="the Loke rejected the file-transfer initialisation or sequence begin",
            remediation=(
                "a Download-Mode entry accepts only one protocol initialisation; power-cycle "
                "into a fresh entry and retry (HF-0002)"
            ),
            citations=("HF-0002",),
            retryable=True,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    if _END_RE.search(output) or _RAW_IN_PROBE_RE.search(output):
        return HeimdallDiagnosis(
            code="END_CONFIRM_MISSING",
            summary="the upload reached 100% but its end-of-transfer confirmation did not arrive",
            remediation=(
                "confirm the printed '[<partition>] upload successful' evidence; do not batch "
                "more than one partition per Download-Mode entry (HF-0002/HF-0003)"
            ),
            citations=("HF-0002", "HF-0003"),
            retryable=True,
            uploaded_partitions=uploaded,
            route=ROUTE_HEIMDALL,
        )

    if _BULK_TIMEOUT_RE.search(output):
        return HeimdallDiagnosis(
            code="USB_TRANSFER_TIMEOUT",
            summary="the USB bulk transfer timed out before any sequence evidence",
            remediation=(
                "re-seat the cable, use a direct port, power-cycle into Download Mode, and "
                "retry (HF-0003)"
            ),
            citations=("HF-0003",),
            retryable=True,
            uploaded_partitions=uploaded,
        )

    if _ERASE_NACK_RE.search(output):
        return HeimdallDiagnosis(
            code="ERASE_USERDATA_UNSUPPORTED",
            summary=(
                "the device rejected the Odin erase-userdata command (0x64/0x07) with a "
                "NACK; this firmware does not support a factory reset through Download Mode"
            ),
            remediation=(
                "do not retry the erase; remove the screen lock through the device's own "
                "recovery factory reset (Vol Up + Power) or a vendor tool, and record a "
                "hardware finding (HF-0006)"
            ),
            citations=("HF-0006",),
            retryable=False,
            uploaded_partitions=uploaded,
            route=ROUTE_RECOVERY_WIPE,
        )

    return HeimdallDiagnosis(
        code="UNKNOWN_FAILURE",
        summary="Heimdall exited with an error that matches no cited failure pattern",
        remediation=(
            "keep the log, check the device is still in Download Mode, and record a hardware "
            "finding before retrying (no source means UNKNOWN)"
        ),
        citations=("UNKNOWN",),
        retryable=False,
        uploaded_partitions=uploaded,
    )
