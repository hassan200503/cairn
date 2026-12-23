import { useEffect, useState } from "react";
import { apiGet, apiPost } from "../api";
import { Button, Card, EmptyState, Pill, ProgressBar, Spinner, formatTime } from "../components";
import { usePolicy } from "../hooks";
import { Icon } from "../icons";
import type { PageId } from "../nav";
import type { DemoWorkspace, JobListResult, StatePayload, WizardResult } from "../types";

const WORKFLOW: Array<{
  step: string;
  title: string;
  text: string;
  page: PageId;
  icon: "doctor" | "device" | "wizard" | "execute";
}> = [
  {
    step: "01",
    title: "Host Doctor",
    text: "Check drivers, USB, power, and link soak before touching a device.",
    page: "doctor",
    icon: "doctor",
  },
  {
    step: "02",
    title: "Device Probe",
    text: "Read getvar evidence and record a device fingerprint. Read-only, always.",
    page: "device",
    icon: "device",
  },
  {
    step: "03",
    title: "Preflight Wizard",
    text: "Hash the package, verify trust, rollback, Virtual A/B, recovery, plan, and safety.",
    page: "wizard",
    icon: "wizard",
  },
  {
    step: "04",
    title: "Execute (SIM)",
    text: "Run the approved plan in the transcript simulator. Every write is journaled.",
    page: "execute",
    icon: "execute",
  },
];

export function OverviewPage({ navigate }: { navigate: (page: PageId) => void }) {
  const { policy } = usePolicy();
  const realEnabled = policy?.enabled === true;
  const [state, setState] = useState<StatePayload | null>(null);
  const [stateError, setStateError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<JobListResult["jobs"]>([]);
  const [jobsLoading, setJobsLoading] = useState(true);
  const [jobsError, setJobsError] = useState<string | null>(null);
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState<string | null>(null);
  const [demoResult, setDemoResult] = useState<WizardResult | null>(null);

  useEffect(() => {
    let cancelled = false;
    void apiPost<StatePayload>("state")
      .then((payload) => {
        if (!cancelled) setState(payload);
      })
      .catch((error: unknown) => {
        if (!cancelled) setStateError(error instanceof Error ? error.message : "State unavailable");
      });
    void apiGet<JobListResult>("/api/jobs?limit=5")
      .then((payload) => {
        if (!cancelled) setJobs(payload.jobs ?? []);
      })
      .catch((error: unknown) => {
        if (!cancelled) setJobsError(error instanceof Error ? error.message : "Jobs unavailable");
      })
      .finally(() => {
        if (!cancelled) setJobsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function runDemoPreflight() {
    setDemoLoading(true);
    setDemoError(null);
    setDemoResult(null);
    try {
      const workspace = await apiPost<DemoWorkspace>("demo");
      const result = await apiPost<WizardResult>("wizard", { ...workspace });
      setDemoResult(result);
    } catch (error) {
      setDemoError(error instanceof Error ? error.message : "Demo preflight failed");
    } finally {
      setDemoLoading(false);
    }
  }

  return (
    <div className="page page-overview">
      <section className="hero">
        <div className="hero-glow" />
        <div className="hero-copy">
          <div className="eyebrow">Fail-safe flashing workbench</div>
          <h1>
            Know the path
            <br />
            <span className="gradient-text">before you write a byte.</span>
          </h1>
          <p className="hero-lede">
            Cairn refuses unsafe jobs before writing, verifies every write at a stated level,
            journals every step, and checks recovery before taking risk.
          </p>
          <div className="hero-actions">
            <Button icon="wizard" onClick={() => navigate("wizard")}>
              Start preflight
            </Button>
            <Button variant="secondary" icon="device" onClick={() => navigate("device")}>
              Probe a device
            </Button>
            <Button
              variant="ghost"
              icon="play"
              loading={demoLoading}
              onClick={() => void runDemoPreflight()}
            >
              Run demo preflight
            </Button>
          </div>
          {stateError && <p className="inline-error">{stateError}</p>}
          <div className="hero-facts">
            <div>
              <span>Version</span>
              <strong>{state ? `v${state.version}` : "…"}</strong>
            </div>
            <div>
              <span>Platform</span>
              <strong>{state?.platform ?? "…"}</strong>
            </div>
            <div>
              <span>Python</span>
              <strong>{state?.python ?? "…"}</strong>
            </div>
            <div>
              <span>Write mode</span>
              <strong className="fact-sim">
                <Icon name="lock" size={13} /> {realEnabled ? "REAL ENABLED (OPERATOR RISK)" : "SIMULATED"}
              </strong>
            </div>
          </div>
        </div>
        <div className="hero-art" aria-hidden="true">
          <div className="orb orb-one" />
          <div className="orb orb-two" />
          <svg viewBox="0 0 320 320" className="cairn-graphic">
            <defs>
              <linearGradient id="stone" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stopColor="#4ade80" stopOpacity="0.95" />
                <stop offset="1" stopColor="#38bdf8" stopOpacity="0.75" />
              </linearGradient>
              <linearGradient id="stone-soft" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stopColor="#4ade80" stopOpacity="0.32" />
                <stop offset="1" stopColor="#38bdf8" stopOpacity="0.12" />
              </linearGradient>
            </defs>
            <circle cx="160" cy="160" r="128" fill="none" stroke="rgba(148,163,184,0.16)" />
            <circle cx="160" cy="160" r="96" fill="none" stroke="rgba(148,163,184,0.1)" />
            <path d="M160 54 234 184a12 12 0 0 1-10.4 18H96.4A12 12 0 0 1 86 184z" fill="url(#stone-soft)" stroke="url(#stone)" strokeWidth="2" />
            <path d="M160 108 202 184a8 8 0 0 1-6.9 12h-70.2a8 8 0 0 1-6.9-12z" fill="url(#stone-soft)" stroke="url(#stone)" strokeWidth="2" />
            <path d="M160 150 180 184a5 5 0 0 1-4.3 7.5h-31.4A5 5 0 0 1 140 184z" fill="url(#stone)" opacity="0.85" />
            <rect x="86" y="230" width="148" height="8" rx="4" fill="url(#stone)" opacity="0.55" />
            <rect x="112" y="250" width="96" height="5" rx="2.5" fill="url(#stone)" opacity="0.25" />
          </svg>
        </div>
      </section>

      <div className="boundary-note">
        <span className="boundary-icon">
          <Icon name="lock" size={16} />
        </span>
        <div>
          <strong>{realEnabled ? "Operator-enabled real path" : "Simulator-only surface"}</strong>
          <p>
            {state?.boundary ??
              "This dashboard executes writes only through the transcript simulator (ADR-027). The CLI exposes gated real transports separately."}
          </p>
        </div>
      </div>

      {(demoLoading || demoError || demoResult) && (
        <Card
          className="demo-card"
          title="Demo preflight"
          subtitle="SYNTHETIC package + SIM123 transcript; read-only and SIMULATED"
          icon="wizard"
          actions={
            demoResult ? (
              <>
                <Pill value={demoResult.outcome ?? "UNKNOWN"} />
                <Pill value={demoResult.pre_safety?.verdict ?? "UNKNOWN"} />
              </>
            ) : undefined
          }
        >
          {demoLoading && <Spinner label="Running the synthetic preflight..." />}
          {demoError && (
            <p className="inline-error" role="alert">
              {demoError}
            </p>
          )}
          {demoResult && (
            <div className="demo-result">
              <p className="muted">
                {demoResult.pre_safety?.blocking?.length
                  ? `Blocking rules: ${demoResult.pre_safety.blocking.join(", ")}.`
                  : "No blocking rules were reported."}{" "}
                Missing evidence stays UNKNOWN; the demo proves the pipeline, not a device.
              </p>
              <div className="demo-stage-grid">
                {(demoResult.stages ?? []).map((stage) => (
                  <div className="demo-stage" key={stage.stage}>
                    <span>{stage.title ?? stage.stage}</span>
                    <Pill value={stage.outcome} />
                  </div>
                ))}
              </div>
            </div>
          )}
        </Card>
      )}

      <section className="section-block">
        <div className="section-heading">
          <div>
            <div className="eyebrow">Guided path</div>
            <h2>From unknown device to journaled result</h2>
          </div>
          <span className="section-note">Each stage is evidence-gated; UNKNOWN blocks.</span>
        </div>
        <div className="workflow-grid">
          {WORKFLOW.map((item) => (
            <button
              key={item.page}
              className="workflow-card"
              type="button"
              onClick={() => navigate(item.page)}
            >
              <div className="workflow-top">
                <span className="workflow-step">{item.step}</span>
                <span className="workflow-icon">
                  <Icon name={item.icon} size={19} />
                </span>
              </div>
              <h3>{item.title}</h3>
              <p>{item.text}</p>
              <span className="workflow-link">
                Open stage <Icon name="arrow" size={14} />
              </span>
            </button>
          ))}
        </div>
      </section>

      <div className="two-col">
        <Card
          title="Recent jobs"
          subtitle="Durable local queue with live SSE events"
          icon="jobs"
          actions={
            <Button variant="ghost" icon="arrow" onClick={() => navigate("jobs")}>
              View all
            </Button>
          }
        >
          {jobsLoading ? (
            <Spinner label="Loading jobs…" />
          ) : jobsError ? (
            <p className="muted">{jobsError}</p>
          ) : !jobs || jobs.length === 0 ? (
            <EmptyState
              icon="jobs"
              title="No jobs yet"
              text="Queue a probe, doctor, plan, wizard, or simulator execute from the Jobs page."
            />
          ) : (
            <div className="mini-job-list">
              {jobs.map((job) => (
                <button
                  key={job.id}
                  type="button"
                  className="mini-job"
                  onClick={() => navigate("jobs")}
                >
                  <div className="mini-job-top">
                    <span className="mono muted">{job.id.slice(0, 8)}</span>
                    <span className="mini-job-kind">{job.kind}</span>
                    <Pill value={job.state} />
                  </div>
                  <div className="mini-job-meta">
                    <span>{job.message}</span>
                    <span>{formatTime(job.created_at)}</span>
                  </div>
                  <ProgressBar value={job.progress} />
                </button>
              ))}
            </div>
          )}
        </Card>

        <Card title="Safety semantics" subtitle="The three-state contract" icon="shield">
          <div className="semantics-list">
            <div className="semantic semantic-good">
              <Pill value="TRUE" />
              <div>
                <strong>Proven by evidence</strong>
                <p>The fact is present, fresh, sourced, and supports proceeding.</p>
              </div>
            </div>
            <div className="semantic semantic-bad">
              <Pill value="FALSE" />
              <div>
                <strong>Unsafe, never overridable</strong>
                <p>A failed check blocks the job. No operator override can erase it.</p>
              </div>
            </div>
            <div className="semantic semantic-warn">
              <Pill value="UNKNOWN" />
              <div>
                <strong>Not known, so it blocks</strong>
                <p>Missing evidence is never treated as a pass.</p>
              </div>
            </div>
          </div>
        </Card>
      </div>

      <Card
        title="Verification levels"
        subtitle="Every verified claim carries a level from V0 to V3"
        icon="layers"
      >
        {state ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Level</th>
                  <th>Meaning</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(state.levels).map(([level, meaning]) => (
                  <tr key={level}>
                    <td>
                      <span className="level-badge">{level}</span>
                    </td>
                    <td>{meaning}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Spinner label="Loading levels…" />
        )}
      </Card>
    </div>
  );
}
