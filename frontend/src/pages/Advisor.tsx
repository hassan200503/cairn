import { useEffect, useState } from "react";
import { apiGet, apiPost } from "../api";
import { Button, Card, EmptyState, ErrorBox, Field, PageHeader, Pill } from "../components";
import type { AdvisorAnswer, AdvisorStatus, Job, JobListResult } from "../types";

export function AdvisorPage() {
  const [status, setStatus] = useState<AdvisorStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [jobsError, setJobsError] = useState<string | null>(null);
  const [selectedJob, setSelectedJob] = useState("");
  const [question, setQuestion] = useState("");
  const [grounded, setGrounded] = useState(false);
  const [answer, setAnswer] = useState<AdvisorAnswer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void apiPost<AdvisorStatus>("advisor", { action: "status" })
      .then((payload) => {
        if (!cancelled) setStatus(payload);
      })
      .catch((err: unknown) => {
        if (!cancelled) setStatusError(err instanceof Error ? err.message : "Status unavailable");
      });
    void apiGet<JobListResult>("/api/jobs?limit=50")
      .then((payload) => {
        if (!cancelled) setJobs(payload.jobs ?? []);
      })
      .catch((err: unknown) => {
        if (!cancelled) setJobsError(err instanceof Error ? err.message : "Jobs unavailable");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function explainJob() {
    if (!selectedJob) {
      setError("Select a job to explain.");
      return;
    }
    setLoading(true);
    setError(null);
    setAnswer(null);
    try {
      setAnswer(
        await apiPost<AdvisorAnswer>("advisor", {
          action: "explain_job",
          job_id: selectedJob,
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "The advisor could not explain the job.");
    } finally {
      setLoading(false);
    }
  }

  async function ask() {
    if (!question.trim()) {
      setError("Enter a question for the advisor.");
      return;
    }
    setLoading(true);
    setError(null);
    setAnswer(null);
    try {
      setAnswer(
        await apiPost<AdvisorAnswer>("advisor", {
          action: grounded ? "grounded" : "explain",
          question: question.trim(),
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "The advisor could not answer the question.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Advisory AI, read-only tools only"
        title="Advisor"
        description="Ask for a plain-language explanation of a job or a question. Grounded mode can call read-only evidence tools only; the advisor has no write tools, cannot approve or execute writes, and every answer is validated against the supplied facts."
        actions={
          <Pill
            value={status?.configured ? "MODEL READY" : "DETERMINISTIC"}
            tone={status?.configured ? "info" : "neutral"}
          />
        }
      />

      {statusError && <ErrorBox message={statusError} />}
      {jobsError && <ErrorBox message={jobsError} />}

      <div className="form-grid form-grid-2">
        <Card title="Explain a job" subtitle="POST /api/advisor" icon="spark">
          <Field label="job" hint="Jobs include read-only checks and simulator runs">
            <select
              className="input"
              value={selectedJob}
              onChange={(event) => setSelectedJob(event.target.value)}
            >
              <option value="">Select a job</option>
              {jobs.map((job) => (
                <option key={job.id} value={job.id}>
                  {job.kind} · {job.state} · {job.id.slice(0, 8)}
                </option>
              ))}
            </select>
          </Field>
          <div className="form-actions">
            <Button icon="spark" loading={loading} onClick={() => void explainJob()}>
              Explain job
            </Button>
          </div>
          {jobs.length === 0 && <EmptyState title="No jobs yet" text="Queue a read-only check on the Jobs page first." />}
        </Card>

        <Card title="Ask the advisor" subtitle="Question and answer" icon="info">
          <Field label="question" hint="Up to 2000 characters; treated as untrusted data">
            <textarea
              className="input"
              rows={4}
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="Why did the preflight block? What should I check next?"
            />
          </Field>
          <label className="real-gate-toggle">
            <input
              type="checkbox"
              checked={grounded}
              onChange={(event) => setGrounded(event.target.checked)}
            />
            <span>Use read-only evidence tools (grounded mode)</span>
          </label>
          <div className="form-actions">
            <Button icon="play" loading={loading} onClick={() => void ask()}>
              Ask {grounded ? "grounded " : ""}advisor
            </Button>
          </div>
        </Card>
      </div>

      <Card title="Advisor boundary" subtitle="Stated by the service" icon="lock">
        <p>{status?.boundary ?? "Advisory only. The advisor has no tool access."}</p>
        {status && (
          <ul className="check-list">
            <li>Configured model: {status.configured ? `${status.model} at ${status.endpoint}` : "none"}</li>
            <li>API key set: {status.api_key_set ? "yes" : "no"}</li>
            <li>
              Read-only evidence tools:{" "}
              {status.read_only_tools ? "available in grounded mode" : "no"}
            </li>
            <li>Write tools: no</li>
            <li>Influences write path: {status.influences_write_path ? "yes" : "no"}</li>
          </ul>
        )}
        {status && !status.configured && (
          <p className="muted">
            Set <span className="mono">CAIRN_LLM_BASE_URL</span> and{" "}
            <span className="mono">CAIRN_LLM_MODEL</span> (plus{" "}
            <span className="mono">CAIRN_LLM_API_KEY</span> if needed) to enable the model. Without a
            model, the advisor returns deterministic safety guidance.
          </p>
        )}
      </Card>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {answer && (
          <Card
            title="Advisor answer"
            subtitle="Read-only guidance; not an approval"
            icon="spark"
            actions={
              <>
                <Pill value={answer.mode === "model" ? "MODEL" : "DETERMINISTIC"} tone="info" />
                <Pill
                  value={answer.tool_access_scope === "read-only" ? "READ-ONLY TOOLS" : "NO TOOLS"}
                  tone="neutral"
                />
              </>
            }
          >
            {answer.fallback_reason && (
              <p className="muted">Fallback reason: {answer.fallback_reason}</p>
            )}
            <p>
              <strong>{answer.summary}</strong>
            </p>
            {answer.observations.length > 0 && (
              <>
                <h4>Observations</h4>
                <ul className="check-list">
                  {answer.observations.map((item, index) => (
                    <li key={`obs-${index}`}>{item}</li>
                  ))}
                </ul>
              </>
            )}
            {answer.recommended_checks.length > 0 && (
              <>
                <h4>Recommended read-only checks</h4>
                <ul className="check-list">
                  {answer.recommended_checks.map((item, index) => (
                    <li key={`check-${index}`}>{item}</li>
                  ))}
                </ul>
              </>
            )}
            {answer.questions_for_operator.length > 0 && (
              <>
                <h4>Questions for the operator</h4>
                <ul className="check-list">
                  {answer.questions_for_operator.map((item, index) => (
                    <li key={`question-${index}`}>{item}</li>
                  ))}
                </ul>
              </>
            )}
            {(answer.tools_used ?? []).length > 0 && (
              <>
                <h4>Read-only tools used</h4>
                <ul className="check-list">
                  {(answer.tools_used ?? []).map((tool, index) => (
                    <li key={`tool-${index}`}>
                      <span className="mono">{tool.name}</span> · status {tool.status}
                    </li>
                  ))}
                </ul>
              </>
            )}
            {answer.citations.length > 0 && (
              <p className="muted">Citations: {answer.citations.join(", ")}</p>
            )}
            <p className="muted">{answer.boundary}</p>
          </Card>
        )}
      </div>
    </div>
  );
}
