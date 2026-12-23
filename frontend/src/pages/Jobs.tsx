import { useEffect, useState } from "react";
import { ApiError, apiGet, apiPost, streamJob } from "../api";
import {
  Button,
  Card,
  CodeBlock,
  EmptyState,
  ErrorBox,
  Field,
  PageHeader,
  Pill,
  ProgressBar,
  Spinner,
  formatTime,
  safeText,
} from "../components";
import { Icon } from "../icons";
import type { Job, JobListResult, JobStreamEvent } from "../types";

const KINDS = ["probe", "doctor", "plan", "wizard", "execute", "samsung"];

function eventSummary(event: JobStreamEvent): string {
  const payload = event.data;
  if (event.kind === "done") {
    const state = typeof payload.state === "string" ? payload.state : "done";
    return `job ${state}`;
  }
  if (event.kind === "progress") {
    return `${safeText(payload.progress)}% · ${safeText(payload.message)}`;
  }
  if (event.kind === "finished") {
    return safeText(payload.message ?? payload.state);
  }
  if (event.kind === "failed" || event.kind === "interrupted") {
    return safeText(payload.error ?? payload.state);
  }
  if (event.kind === "created") {
    return `kind ${safeText(payload.kind)}`;
  }
  return JSON.stringify(payload);
}

export function JobsPage() {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [jobsLoading, setJobsLoading] = useState(true);
  const [jobsError, setJobsError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [watchNonce, setWatchNonce] = useState(0);
  const [events, setEvents] = useState<JobStreamEvent[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [kind, setKind] = useState("probe");
  const [requestText, setRequestText] = useState("{}");
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function refresh(showLoading = false) {
    if (showLoading) setJobsLoading(true);
    try {
      const payload = await apiGet<JobListResult>("/api/jobs?limit=100");
      setJobs(payload.jobs ?? []);
      setJobsError(null);
    } catch (error) {
      setJobsError(error instanceof Error ? error.message : "Cannot load jobs");
    } finally {
      if (showLoading) setJobsLoading(false);
    }
  }

  useEffect(() => {
    void refresh(true);
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    const controller = new AbortController();
    let active = true;
    setEvents([]);
    setStreamError(null);
    setStreaming(true);
    void streamJob(
      selectedId,
      (event) => {
        if (!active) return;
        setEvents((current) => [...current.slice(-499), event]);
      },
      controller.signal,
    )
      .then(() => {
        if (active) void refresh();
      })
      .catch((error: unknown) => {
        if (!active || controller.signal.aborted) return;
        setStreamError(error instanceof Error ? error.message : "Event stream failed");
      })
      .finally(() => {
        if (active) setStreaming(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [selectedId, watchNonce]);

  const selectedJob = selectedId ? jobs.find((job) => job.id === selectedId) ?? null : null;

  function watchJob(id: string) {
    if (id === selectedId) setWatchNonce((value) => value + 1);
    else setSelectedId(id);
  }

  async function submit() {
    let request: unknown;
    try {
      request = JSON.parse(requestText || "{}");
    } catch (error) {
      setSubmitError(`request JSON: ${error instanceof Error ? error.message : "invalid JSON"}`);
      return;
    }
    if (typeof request !== "object" || request === null || Array.isArray(request)) {
      setSubmitError("request JSON must be an object");
      return;
    }
    setSubmitting(true);
    setSubmitError(null);
    try {
      const payload = await apiPost<{ job: Job }>("jobs", {
        kind,
        request: request as Record<string, unknown>,
      });
      await refresh();
      setSelectedId(payload.job.id);
      setWatchNonce((value) => value + 1);
    } catch (error) {
      setSubmitError(error instanceof Error ? error.message : "Cannot queue job");
    } finally {
      setSubmitting(false);
    }
  }

  async function cancel(id: string) {
    setSubmitError(null);
    try {
      await apiPost(`jobs/${encodeURIComponent(id)}/cancel`);
      await refresh();
    } catch (error) {
      if (error instanceof ApiError) setSubmitError(error.message);
      else setSubmitError(error instanceof Error ? error.message : "Cannot cancel job");
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Durable local queue"
        title="Jobs"
        description="Run read-only checks and simulator flows in the background, serialized per device. Request bodies stay in memory; queued or running jobs fail closed after a restart."
        actions={
          <Button variant="secondary" icon="refresh" onClick={() => void refresh(true)}>
            Refresh
          </Button>
        }
      />

      <div className="jobs-grid">
        <div className="stack">
          <Card title="Queue a job" subtitle="POST /api/jobs" icon="jobs">
            <div className="form-grid form-grid-2">
              <Field label="kind">
                <select
                  className="input"
                  value={kind}
                  onChange={(event) => setKind(event.target.value)}
                >
                  {KINDS.map((item) => (
                    <option key={item} value={item}>
                      {item}
                      {item === "execute" ? " (SIM)" : item === "samsung" ? " (Download Mode)" : ""}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Request JSON" hint="Same body as the endpoint; stored in memory only.">
                <textarea
                  className="input mono"
                  rows={4}
                  value={requestText}
                  onChange={(event) => setRequestText(event.target.value)}
                  spellCheck={false}
                />
              </Field>
            </div>
            {submitError && <ErrorBox message={submitError} />}
            <div className="form-actions">
              <Button icon="play" loading={submitting} onClick={() => void submit()}>
                Queue job
              </Button>
              <span className="muted">Per-device locks serialize jobs targeting the same device.</span>
            </div>
          </Card>

          <Card
            title="Job queue"
            subtitle={`${jobs.length} job${jobs.length === 1 ? "" : "s"} · newest first`}
            icon="layers"
          >
            {jobsLoading ? (
              <Spinner label="Loading jobs…" />
            ) : jobsError ? (
              <ErrorBox message={jobsError} />
            ) : jobs.length === 0 ? (
              <EmptyState
                icon="jobs"
                title="No jobs yet"
                text="Queue a probe, doctor, plan, wizard, or simulator execute above."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table job-table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Kind</th>
                      <th>State</th>
                      <th>Progress</th>
                      <th>Message</th>
                      <th>Created</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {jobs.map((job) => (
                      <tr
                        key={job.id}
                        className={job.id === selectedId ? "selected-row" : ""}
                        onClick={() => watchJob(job.id)}
                      >
                        <td className="mono">{job.id.slice(0, 8)}</td>
                        <td>{job.kind}</td>
                        <td>
                          <Pill value={job.state} />
                        </td>
                        <td className="progress-cell">
                          <ProgressBar value={job.progress} />
                          <span className="mono muted">{job.progress}%</span>
                        </td>
                        <td className="muted">{job.message}</td>
                        <td className="mono muted">{formatTime(job.created_at)}</td>
                        <td className="row-actions">
                          {job.state === "queued" && (
                            <button
                              type="button"
                              className="icon-btn"
                              title="Cancel queued job"
                              onClick={(event) => {
                                event.stopPropagation();
                                void cancel(job.id);
                              }}
                            >
                              <Icon name="stop" size={15} />
                            </button>
                          )}
                          <button
                            type="button"
                            className="icon-btn"
                            title="Stream events"
                            onClick={(event) => {
                              event.stopPropagation();
                              watchJob(job.id);
                            }}
                          >
                            <Icon name="play" size={15} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <Card
          title="Live stream"
          subtitle={selectedJob ? `${selectedJob.id.slice(0, 8)} · ${selectedJob.kind}` : "SSE event log"}
          icon="terminal"
          actions={
            selectedJob ? (
              <>
                <Pill value={selectedJob.state} />
                {streaming && <span className="live-dot" title="Streaming" />}
              </>
            ) : undefined
          }
          className="stream-card"
        >
          {!selectedJob ? (
            <EmptyState
              icon="terminal"
              title="Select a job"
              text="Submit a job or click a queue row to open its Server-Sent Event stream."
            />
          ) : (
            <div className="stream-body">
              <div className="stream-summary">
                <div className="stream-progress">
                  <ProgressBar value={selectedJob.progress} />
                  <span className="mono">{selectedJob.progress}%</span>
                </div>
                <p className="muted">{selectedJob.message}</p>
                {selectedJob.error && <ErrorBox message={selectedJob.error} />}
                {selectedJob.state === "queued" && (
                  <Button
                    variant="secondary"
                    icon="stop"
                    onClick={() => void cancel(selectedJob.id)}
                  >
                    Cancel queued job
                  </Button>
                )}
                {selectedJob.result && (
                  <details className="details">
                    <summary>Result payload</summary>
                    <CodeBlock value={selectedJob.result} maxHeight={240} />
                  </details>
                )}
              </div>

              {streamError && <ErrorBox message={streamError} />}

              <div className="timeline" aria-live="polite">
                {events.length === 0 && streaming && <Spinner label="Waiting for events…" />}
                {events.map((event, index) => (
                  <div className="timeline-item" key={`${event.kind}-${index}`}>
                    <span className={`timeline-dot timeline-${event.kind}`} />
                    <div className="timeline-content">
                      <div className="timeline-head">
                        <strong>{event.kind}</strong>
                        {event.kind === "done" && <Pill value={safeText(event.data.state)} />}
                      </div>
                      <p>{eventSummary(event)}</p>
                    </div>
                  </div>
                ))}
              </div>
              {!streaming && events.length > 0 && (
                <p className="stream-closed">
                  <Icon name="check" size={14} /> Stream closed
                </p>
              )}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
