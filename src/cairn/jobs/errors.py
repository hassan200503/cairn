"""Typed errors for the durable job layer."""

from __future__ import annotations

from cairn.core.errors import CairnError


class JobError(CairnError):
    code = "JOB_ERROR"


class JobStoreError(JobError):
    code = "JOB_STORE_ERROR"


class JobStateError(JobError):
    code = "JOB_STATE_ERROR"
