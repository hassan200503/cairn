"""Reconstruct approval bindings from a persisted preflight session."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from cairn.approval.binding import ApprovalInputs
from cairn.wizard.session import SessionOutcome, WizardError, load_session
from cairn.wizard.stages import reload_session_plan


def session_approval_inputs(
    path: Path,
    command: str,
    *,
    require_ready: bool,
    now: datetime | None = None,
) -> ApprovalInputs:
    """Reload session inputs and reconstruct the immutable approval binding."""
    session = load_session(path)
    allowed = (
        (SessionOutcome.READY,) if require_ready else (SessionOutcome.READY, SessionOutcome.CLEARED)
    )
    if session.outcome not in allowed:
        expected = "READY" if require_ready else "READY or CLEARED"
        raise WizardError(f"{command} requires a {expected} wizard session")
    if session.bundle is None or session.device is None or session.pre_safety is None:
        raise WizardError("wizard session is missing its approval binding inputs")
    if session.pre_safety.get("can_proceed") is not True:
        raise WizardError("wizard session pre-approval safety gate does not permit approval")
    snapshot = session.pre_safety.get("evidence_snapshot_sha256")
    if snapshot != session.bundle.evidence_snapshot_sha256:
        raise WizardError("wizard session safety snapshot does not match its approval bundle")
    binding = session.device.binding()
    if binding is None:
        raise WizardError("wizard session device binding is unavailable")
    observed_at = now if now is not None else datetime.now(UTC)
    if binding.source.value != "probed" or not session.device.is_fresh(observed_at):
        raise WizardError(
            "wizard session device probe is stale or not device evidence; rerun wizard"
        )

    reloaded = reload_session_plan(session)
    if reloaded.plan.plan_sha256 != session.bundle.plan_sha256:
        raise WizardError("reloaded wizard plan does not match its approval bundle")
    return ApprovalInputs(
        plan_sha256=session.bundle.plan_sha256,
        evidence_snapshot_sha256=session.bundle.evidence_snapshot_sha256,
        archive_sha256=session.bundle.archive_sha256,
        package_hashes=session.bundle.package_hashes,
        device=binding,
        tools=session.bundle.tools,
    )
