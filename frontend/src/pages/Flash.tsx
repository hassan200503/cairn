import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiPost, fetchPolicy, streamJob } from "../api";
import { Button, ErrorBox, Pill, ProgressBar, Spinner, formatTime, safeText } from "../components";
import { Icon } from "../icons";
import type { DeviceEntry, DeviceListResult, Job, JobStreamEvent, PolicyInfo } from "../types";

type Phase = "detect" | "simulate" | "learn" | "realgate" | "real" | "done" | "blocked";

interface SessionEvent extends JobStreamEvent {
  seq: number;
}

interface PhaseInfo {
  phase: string;
  label: string;
  state: string;
  attempt: number;
  maxAttempts: number;
  mode: string;
  reason?: string;
  verificationLevel?: string;
}

interface LearningInfo {
  attempt: number;
  promoted: boolean;
  reason: string;
  candidateScore: number;
  baselineScore: number;
  trainingRuns: number;
  totalSamples: number;
  parameterCount: number;
  weightsSha256: string;
  lossStart: number | null;
  lossEnd: number | null;
}

const TERMINAL_KINDS = new Set(["finished", "failed", "cancelled", "done"]);

function eventText(event: JobStreamEvent): string {
  const data = event.data;
  if (event.kind === "thinking") {
    const reasoning = data.reasoning;
    return typeof reasoning === "string" && reasoning.trim()
      ? reasoning
      : "The model is reasoning.";
  }
  if (event.kind === "assistant") {
    const content = data.content;
    if (typeof content === "string" && content.trim()) return content;
    const calls = Array.isArray(data.calls) ? data.calls : [];
    return calls.length > 0 ? "Plan expressed as tool calls." : "Model step complete.";
  }
  if (event.kind === "tool_started") {
    const args = data.arguments;
    const argsText = args && typeof args === "object" ? JSON.stringify(args) : "{}";
    return `${safeText(data.name)} ${argsText}`;
  }
  if (event.kind === "tool_finished") {
    const state = data.ok === false ? "failed" : "succeeded";
    return `Tool ${safeText(data.name)} ${state} (status ${safeText(data.status)}).`;
  }
  if (event.kind === "agent_finished") {
    const final = data.final_text;
    return typeof final === "string" && final.trim() ? final : "AI session finished.";
  }
  if (event.kind === "progress") {
    return `${safeText(data.progress)}% · ${safeText(data.message)}`;
  }
  if (event.kind === "failed") {
    return safeText(data.error ?? "The job failed.");
  }
  if (event.kind === "finished") {
    return safeText(data.message ?? data.state ?? "The job finished.");
  }
  if (event.kind === "done") {
    return `Job ${safeText(data.state)}`;
  }
  if (event.kind === "agent_started") {
    const model = data.model ?? "configured model";
    return `Session started with ${safeText(model)}.`;
  }
  if (event.kind === "agent_configured") {
    return `Model ${safeText(data.provider)} / ${safeText(data.model)}. ${safeText(data.note)}`;
  }
  if (event.kind === "flash_phase") {
    const reason = data.reason ? ` ${safeText(data.reason)}` : "";
    return `Attempt ${safeText(data.attempt ?? 1)} of ${safeText(data.max_attempts ?? 1)}: ${safeText(data.state)}.${reason}`;
  }
  if (event.kind === "flash_retry") {
    return `Attempt ${safeText(data.attempt)} failed: ${safeText(data.reason)}. The model will reason and retry.`;
  }
  if (event.kind === "flash_learning") {
    if (data.ok === false) return `Learning update failed: ${safeText(data.error)}`;
    return `Trained on ${safeText(data.training_samples)} samples. Held-out candidate ${safeText(data.candidate_score)} vs baseline ${safeText(data.baseline_score)}. ${safeText(data.reason)}`;
  }
  if (event.kind === "flash_real_result") {
    if (data.ok === false) return `Real flash blocked: ${safeText(data.error)}`;
    return `Real flash result: ${safeText(data.reason ?? data.verdict ?? "completed")}.`;
  }
  return JSON.stringify(data);
}

function eventTitle(event: JobStreamEvent): string {
  switch (event.kind) {
    case "thinking":
      return "AI thoughts";
    case "assistant":
      return "AI plan";
    case "tool_started":
      return `Calling ${safeText(event.data.name)}`;
    case "tool_finished":
      return event.data.ok === false
        ? `Tool failed: ${safeText(event.data.name)}`
        : `Tool result: ${safeText(event.data.name)}`;
    case "agent_started":
      return "Session started";
    case "agent_configured":
      return "Model configured";
    case "agent_finished":
      return "AI conclusion";
    case "progress":
      return "Progress";
    case "finished":
      return "Finished";
    case "failed":
      return "Failed";
    case "done":
      return "Stream closed";
    case "flash_flow_started":
      return "Simulation-first flow started";
    case "flash_phase":
      return `Phase · ${safeText(event.data.label ?? event.data.phase)}`;
    case "flash_retry":
      return "Self-healing retry";
    case "flash_learning":
      return event.data.ok === false ? "Learning error" : "Neural network update";
    case "flash_real_result":
      return event.data.ok === false ? "Real flash blocked" : "Real flash result";
    default:
      return event.kind.replace(/_/g, " ");
  }
}

function toneForEvent(event: JobStreamEvent): string {
  if (event.kind === "tool_finished" && event.data.ok === false) return "bad";
  if (event.kind === "failed" || event.kind === "flash_retry") return "bad";
  if (event.kind === "flash_learning") return event.data.ok === false ? "bad" : "learn";
  if (event.kind === "flash_phase") return event.data.state === "blocked" ? "bad" : "flow";
  if (event.kind === "agent_finished" || event.kind === "finished") return "good";
  if (event.kind === "thinking") return "think";
  if (event.kind === "assistant") return "plan";
  if (event.kind.startsWith("tool")) return "tool";
  return "neutral";
}

function lastPhase(events: SessionEvent[]): PhaseInfo | null {
  for (const event of [...events].reverse()) {
    if (event.kind !== "flash_phase") continue;
    const data = event.data;
    return {
      phase: String(data.phase ?? ""),
      label: String(data.label ?? ""),
      state: String(data.state ?? ""),
      attempt: Number(data.attempt ?? 1),
      maxAttempts: Number(data.max_attempts ?? 1),
      mode: String(data.mode ?? "simulation"),
      reason: typeof data.reason === "string" ? data.reason : undefined,
      verificationLevel:
        typeof data.verification_level === "string" ? data.verification_level : undefined,
    };
  }
  return null;
}

function derivePhase(phaseInfo: PhaseInfo | null, events: SessionEvent[], state: string): Phase {
  if (state === "failed" || state === "cancelled") return "blocked";
  if (phaseInfo) {
    if (phaseInfo.state === "blocked") return "blocked";
    if (phaseInfo.phase === "real") {
      if (phaseInfo.state === "succeeded") return "done";
      if (phaseInfo.state === "waiting") return "realgate";
      return "real";
    }
    if (phaseInfo.phase === "simulate") {
      if (phaseInfo.state === "succeeded") {
        return events.some((event) => event.kind === "flash_learning") ? "learn" : "realgate";
      }
      return "simulate";
    }
    if (phaseInfo.phase === "blocked") return "blocked";
  }
  if (state === "succeeded") return "done";
  if (events.some((event) => event.kind === "flash_learning")) return "learn";
  if (events.length > 0) return "simulate";
  return "detect";
}

function visibleEvents(events: SessionEvent[]): SessionEvent[] {
  return events.filter(
    (event) =>
      event.kind === "thinking" ||
      event.kind === "assistant" ||
      event.kind === "tool_started" ||
      event.kind === "tool_finished" ||
      event.kind === "agent_started" ||
      event.kind === "agent_configured" ||
      event.kind === "agent_finished" ||
      event.kind === "failed" ||
      event.kind === "flash_phase" ||
      event.kind === "flash_retry" ||
      event.kind === "flash_learning" ||
      event.kind === "flash_real_result",
  );
}

function learningFrom(event: JobStreamEvent): LearningInfo | null {
  if (event.kind !== "flash_learning" || event.data.ok === false) return null;
  const data = event.data;
  return {
    attempt: Number(data.attempt ?? 0),
    promoted: data.promoted === true,
    reason: String(data.reason ?? ""),
    candidateScore: Number(data.candidate_score ?? 0),
    baselineScore: Number(data.baseline_score ?? 0),
    trainingRuns: Number(data.training_runs ?? 0),
    totalSamples: Number(data.total_samples ?? 0),
    parameterCount: Number(data.parameter_count ?? 0),
    weightsSha256: String(data.weights_sha256 ?? ""),
    lossStart: typeof data.loss_start === "number" ? data.loss_start : null,
    lossEnd: typeof data.loss_end === "number" ? data.loss_end : null,
  };
}

interface BannerInfo {
  label: string;
  tone: "sim" | "sim-succeeded" | "real" | "gate" | "blocked";
  sub: string;
}

function bannerFor(
  phaseInfo: PhaseInfo | null,
  starting: boolean,
  busy: boolean,
  job: Job | null,
): BannerInfo | null {
  if (starting) {
    return {
      label: "Running simulation flash",
      tone: "sim",
      sub: "The model is checking evidence and running the simulation end to end.",
    };
  }
  if (phaseInfo) {
    const attempt = `Attempt ${phaseInfo.attempt} of ${phaseInfo.maxAttempts}`;
    if (phaseInfo.phase === "simulate") {
      if (phaseInfo.state === "succeeded") {
        return {
          label: "Simulation flash succeeded",
          tone: "sim-succeeded",
          sub: `${attempt} · learning update applied · real gates remain deterministic`,
        };
      }
      if (phaseInfo.state === "blocked") {
        return {
          label: "Simulation flash blocked",
          tone: "blocked",
          sub: phaseInfo.reason ?? "The simulation did not succeed within the attempt budget.",
        };
      }
      return {
        label: "Running simulation flash",
        tone: "sim",
        sub: `${attempt} · the model reasons, acts, and retries on failure`,
      };
    }
    if (phaseInfo.phase === "real") {
      if (phaseInfo.state === "running") {
        return {
          label: "Running real flash",
          tone: "real",
          sub: "Simulation passed. The real write is running through the gated transport.",
        };
      }
      if (phaseInfo.state === "succeeded") {
        return {
          label: "Real flash completed",
          tone: "real",
          sub: "Fastboot exited OKAY. Verification stays at the reported level (V0).",
        };
      }
      if (phaseInfo.state === "waiting") {
        return {
          label: "Ready for real flash",
          tone: "gate",
          sub:
            phaseInfo.reason ??
            "Simulation succeeded. A real write needs policy, confirmation, session, TRUE verdict, and approval.",
        };
      }
      return {
        label: "Real flash blocked",
        tone: "blocked",
        sub: phaseInfo.reason ?? "A deterministic gate refused the real write.",
      };
    }
    if (phaseInfo.phase === "blocked") {
      return {
        label: "Simulation flash blocked",
        tone: "blocked",
        sub: phaseInfo.reason ?? "The flow stopped before a real write.",
      };
    }
  }
  if (job && busy) {
    return {
      label: "Running simulation flash",
      tone: "sim",
      sub: "Queued. The simulation phase always runs first.",
    };
  }
  return null;
}

export function FlashPage() {
  const [devices, setDevices] = useState<DeviceEntry[]>([]);
  const [detectError, setDetectError] = useState<string | null>(null);
  const [detectLoading, setDetectLoading] = useState(true);
  const [simulatedRail, setSimulatedRail] = useState("");
  const [lastScan, setLastScan] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [events, setEvents] = useState<SessionEvent[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [maxSteps, setMaxSteps] = useState("30");
  const [maxAttempts, setMaxAttempts] = useState("3");
  const [packagePath, setPackagePath] = useState("");
  const [indexPath, setIndexPath] = useState("");
  const [statePath, setStatePath] = useState("");
  const [tokenPath, setTokenPath] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [fastbootPath, setFastbootPath] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [runReal, setRunReal] = useState(false);
  const [policy, setPolicy] = useState<PolicyInfo | null>(null);
  const seqRef = useRef(0);

  useEffect(() => {
    void fetchPolicy()
      .then(setPolicy)
      .catch(() => setPolicy(null));
  }, []);

  const scan = useCallback(async () => {
    setDetectError(null);
    try {
      const payload = await apiPost<DeviceListResult>("devices", {
        simulate: simulatedRail.trim() || null,
      });
      setDevices(payload.devices ?? []);
      setLastScan(new Date().toISOString());
      if (payload.error) setDetectError(payload.error);
    } catch (error) {
      setDevices([]);
      setDetectError(error instanceof Error ? error.message : "Cannot probe devices");
    } finally {
      setDetectLoading(false);
    }
  }, [simulatedRail]);

  useEffect(() => {
    void scan();
    const timer = window.setInterval(() => void scan(), 3000);
    return () => window.clearInterval(timer);
  }, [scan]);

  const busy =
    job !== null &&
    !TERMINAL_KINDS.has(job.state) &&
    job.state !== "succeeded" &&
    job.state !== "failed" &&
    job.state !== "cancelled";
  const detected = devices.length > 0;
  const single = devices.length === 1;
  const primaryDevice = devices[0];

  useEffect(() => {
    if (!job) return;
    if (job.state === "succeeded" || job.state === "failed" || job.state === "cancelled") {
      setStreaming(false);
      return;
    }
    const controller = new AbortController();
    setStreamError(null);
    setStreaming(true);
    seqRef.current = 0;
    void streamJob(
      job.id,
      (event) => {
        const seq = (seqRef.current += 1);
        setEvents((current) => [...current.slice(-799), { ...event, seq }]);
        if (event.kind === "failed") {
          setJob((current) =>
            current
              ? { ...current, state: "failed", error: safeText(event.data.error) }
              : current,
          );
        }
        if (event.kind === "finished") {
          const state = typeof event.data.state === "string" ? event.data.state : "succeeded";
          setJob((current) =>
            current
              ? {
                  ...current,
                  state:
                    state === "failed"
                      ? "failed"
                      : state === "cancelled"
                        ? "cancelled"
                        : "succeeded",
                }
              : current,
          );
        }
      },
      controller.signal,
    )
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setStreamError(error instanceof Error ? error.message : "Stream failed");
      })
      .finally(() => setStreaming(false));
    return () => controller.abort();
  }, [job?.id]);

  // Poll the specific job while it runs; the SSE stream carries activity.
  useEffect(() => {
    if (!job || !busy) return;
    const timer = window.setInterval(() => {
      void fetch(`/api/jobs/${encodeURIComponent(job.id)}`, {
        headers: {
          "X-Cairn-Token":
            document.querySelector<HTMLMetaElement>('meta[name="cairn-token"]')?.content ?? "",
        },
      })
        .then((response) => (response.ok ? response.json() : null))
        .then((payload: { job?: Job } | null) => {
          if (payload?.job) setJob(payload.job);
        })
        .catch(() => undefined);
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job, busy]);

  const phaseInfo = useMemo(() => lastPhase(events), [events]);
  const phase = useMemo(
    () => derivePhase(phaseInfo, events, job?.state ?? "queued"),
    [phaseInfo, events, job?.state],
  );
  const feed = useMemo(() => visibleEvents(events), [events]);
  const progress = job?.progress ?? 0;
  const banner = useMemo(
    () => bannerFor(phaseInfo, starting, busy, job),
    [phaseInfo, starting, busy, job],
  );
  const learning = useMemo(() => {
    for (const event of [...events].reverse()) {
      const info = learningFrom(event);
      if (info) return info;
    }
    return null;
  }, [events]);
  const attemptsSeen = useMemo(
    () =>
      events.filter((event) => event.kind === "flash_phase" && event.data.phase === "simulate")
        .length,
    [events],
  );

  const realAllowed = policy?.enabled === true;

  async function startFlash() {
    if (!detected || !single) return;
    setStartError(null);
    setEvents([]);
    setJob(null);
    setStarting(true);
    const request: Record<string, unknown> = {
      simulate: simulatedRail.trim() || null,
      max_steps: Number(maxSteps) || 30,
      max_attempts: Number(maxAttempts) || 3,
    };
    if (packagePath.trim()) request.package = packagePath.trim();
    if (indexPath.trim()) request.index = indexPath.trim();
    if (statePath.trim()) request.state = statePath.trim();
    if (tokenPath.trim()) request.token = tokenPath.trim();
    if (keyPath.trim()) request.key = keyPath.trim();
    if (fastbootPath.trim()) request.fastboot = fastbootPath.trim();
    if (runReal && realAllowed) {
      request.real = true;
      request.confirmation = confirmation;
    }
    try {
      const payload = await apiPost<{ job: Job }>("jobs", {
        kind: "flash_flow",
        request,
      });
      seqRef.current = 0;
      setJob(payload.job);
    } catch (error) {
      setStartError(error instanceof Error ? error.message : "Cannot start AI flash");
    } finally {
      setStarting(false);
    }
  }

  async function cancel() {
    if (!job) return;
    try {
      await apiPost(`jobs/${encodeURIComponent(job.id)}/cancel`, {});
    } catch (error) {
      setStartError(error instanceof Error ? error.message : "Cannot cancel");
    }
  }

  const phases: Array<{ id: Phase; label: string }> = [
    { id: "detect", label: "Detect" },
    { id: "simulate", label: "Simulate" },
    { id: "learn", label: "Learn" },
    { id: "realgate", label: "Real gate" },
    { id: "real", label: "Real flash" },
  ];
  const phaseIndex = phases.findIndex((item) => item.id === phase);

  return (
    <div className="page flash-page">
      <header className="flash-hero">
        <div className="flash-hero-copy">
          <div className="eyebrow">AI-operated workbench</div>
          <h1>
            Plug in a device.{" "}
            <span className="gradient-text">Cairn thinks, simulates, learns, and gates the flash.</span>
          </h1>
          <p className="lede">
            Cairn runs the simulation first, end to end. If it fails, the model reasons about the
            error and retries until it succeeds. After success it learns from the attempt, then
            real flashing starts only through the deterministic gates. Real writes still need the
            local policy, exact confirmation, a TRUE verdict, and an approval token.
          </p>
          <div className="flash-config-row">
            <label className="field flash-rail-field">
              <span className="field-label">Demo transcript (optional)</span>
              <input
                className="input mono"
                value={simulatedRail}
                onChange={(event) => setSimulatedRail(event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </label>
            <label className="field flash-attempts-field">
              <span className="field-label">Max attempts</span>
              <input
                className="input mono"
                type="number"
                min={1}
                max={8}
                value={maxAttempts}
                onChange={(event) => setMaxAttempts(event.target.value)}
              />
            </label>
            <label className="field flash-steps-field">
              <span className="field-label">Max model steps</span>
              <input
                className="input mono"
                type="number"
                min={1}
                max={60}
                value={maxSteps}
                onChange={(event) => setMaxSteps(event.target.value)}
              />
            </label>
            <Button variant="secondary" icon="refresh" onClick={() => void scan()} loading={detectLoading}>
              Scan now
            </Button>
          </div>

          <details className="flash-advanced">
            <summary>Simulation inputs and real-write gate</summary>
            <div className="flash-advanced-grid">
              <label className="field">
                <span className="field-label">Package path (optional)</span>
                <input
                  className="input mono"
                  value={packagePath}
                  onChange={(event) => setPackagePath(event.target.value)}
                  placeholder="/path/factory.zip"
                />
              </label>
              <label className="field">
                <span className="field-label">Hash index path (optional)</span>
                <input
                  className="input mono"
                  value={indexPath}
                  onChange={(event) => setIndexPath(event.target.value)}
                  placeholder="/path/index.json"
                />
              </label>
              <label className="field">
                <span className="field-label">Wizard session (optional)</span>
                <input
                  className="input mono"
                  value={statePath}
                  onChange={(event) => setStatePath(event.target.value)}
                  placeholder="/path/session.json"
                />
              </label>
              <label className="field">
                <span className="field-label">Approval token (optional)</span>
                <input
                  className="input mono"
                  value={tokenPath}
                  onChange={(event) => setTokenPath(event.target.value)}
                  placeholder="/path/approval.json"
                />
              </label>
              <label className="field">
                <span className="field-label">Approval key (optional)</span>
                <input
                  className="input mono"
                  value={keyPath}
                  onChange={(event) => setKeyPath(event.target.value)}
                  placeholder="/path/key.hex"
                />
              </label>
              <label className="field">
                <span className="field-label">Fastboot binary (optional)</span>
                <input
                  className="input mono"
                  value={fastbootPath}
                  onChange={(event) => setFastbootPath(event.target.value)}
                  placeholder="/path/fastboot"
                />
              </label>
            </div>

            <div className={`real-gate-card${realAllowed ? " enabled" : ""}`}>
              <div className="real-gate-head">
                <div>
                  <strong>Real-write gate</strong>
                  <p>
                    {realAllowed
                      ? "Local policy is enabled. The real phase still needs the exact phrase, a READY/CLEARED session, a TRUE verdict, and a valid approval token."
                      : "Local policy keeps real execution off. The simulation and learning still run, then the flow waits for the operator gate."}
                  </p>
                </div>
                <Pill value={realAllowed ? "POLICY ENABLED" : "SIMULATOR-ONLY"} />
              </div>
              <label className="real-gate-toggle">
                <input
                  type="checkbox"
                  checked={runReal && realAllowed}
                  disabled={!realAllowed}
                  onChange={(event) => setRunReal(event.target.checked)}
                />
                <span>After simulation succeeds, run the gated real flash</span>
              </label>
              {realAllowed && runReal && (
                <label className="field">
                  <span className="field-label">Exact confirmation phrase</span>
                  <input
                    className="input mono"
                    value={confirmation}
                    onChange={(event) => setConfirmation(event.target.value)}
                    placeholder={policy?.confirmation_phrase ?? "I ACCEPT A REAL DEVICE WRITE"}
                  />
                </label>
              )}
              <p className="real-gate-note">
                Screen-lock removal is never a bypass. A Samsung factory reset is a separate
                explicit operator action with its own consent and approval; FRP is never bypassed.
              </p>
            </div>
          </details>
        </div>

        <div className={`detect-orb${detected ? " detected" : ""}${detected && single ? " ready" : ""}`}>
          <span className="detect-ring ring-one" />
          <span className="detect-ring ring-two" />
          <span className="detect-ring ring-three" />
          <div className="detect-core">
            <Icon name="device" size={42} />
            <span className="detect-state">
              {detected ? (single ? "DEVICE DETECTED" : "MULTIPLE DEVICES") : "SCANNING"}
            </span>
            <span className="detect-sub">
              {lastScan ? `last scan ${formatTime(lastScan)}` : "waiting for USB"}
            </span>
          </div>
          {simulatedRail.trim() && <span className="detect-sim">SIMULATED TRANSCRIPT</span>}
        </div>
      </header>

      {detectError && <ErrorBox message={detectError} />}

      <section className="flash-device-row">
        <div className={`device-slot${detected ? " online" : ""}`}>
          <div className="device-slot-head">
            <span className="status-dot" />
            <strong>
              {detected ? (single ? "One device ready" : `${devices.length} devices found`) : "No device yet"}
            </strong>
            {simulatedRail.trim() && <Pill value="SIMULATED" />}
          </div>
          {primaryDevice ? (
            <div className="device-slot-body">
              <span className="mono">{primaryDevice.id}</span>
              <span className="muted">
                {primaryDevice.state} · {primaryDevice.transport}
              </span>
            </div>
          ) : (
            <p className="muted">
              Use USB with Fastboot enabled, or enter a transcript path for a synthetic demo.
            </p>
          )}
        </div>

        <button
          type="button"
          className={`flash-glow-button${detected && single ? " armed" : ""}`}
          disabled={!detected || !single || starting || busy}
          onClick={() => void startFlash()}
        >
          <span className="flash-glow-halo" />
          <span className="flash-glow-icon">
            {starting || busy ? <span className="spinner spinner-small" /> : <Icon name="flash" size={22} />}
          </span>
          <span className="flash-glow-copy">
            <strong>
              {busy
                ? "AI flash flow in progress"
                : detected && single
                  ? "Device detected — start AI flash"
                  : detected
                    ? "Choose exactly one device"
                    : "Waiting for a device…"}
            </strong>
            <small>
              {detected && single
                ? "Runs the simulation first, heals failures, learns, then opens the gated real phase."
                : "The button glows green only when Cairn sees exactly one device."}
            </small>
          </span>
          <Icon name="arrow" size={18} />
        </button>
      </section>

      {startError && <ErrorBox message={startError} />}

      {job && (
        <section className="ai-session">
          <div className="ai-session-head">
            <div>
              <div className="eyebrow">Live AI flash flow</div>
              <h2>Job {job.id.slice(0, 8)}</h2>
            </div>
            <div className="ai-session-meta">
              <Pill value={job.state} />
              {phaseInfo?.verificationLevel && <Pill value={phaseInfo.verificationLevel} />}
              {streaming && <span className="live-dot" title="Streaming" />}
              {busy && (
                <Button variant="secondary" icon="stop" onClick={() => void cancel()}>
                  Stop at safe checkpoint
                </Button>
              )}
            </div>
          </div>

          {banner && (
            <div className={`flash-mode-banner mode-${banner.tone}`} role="status" aria-live="polite">
              <span className="mode-orb">
                <span className="mode-orb-core" />
              </span>
              <div className="mode-copy">
                <strong>{banner.label}</strong>
                <span>{banner.sub}</span>
              </div>
              {phaseInfo && (
                <div className="mode-meta">
                  <span className="mode-chip">
                    Attempt {Math.max(1, attemptsSeen || phaseInfo.attempt)} / {phaseInfo.maxAttempts}
                  </span>
                  <span className="mode-chip">{phaseInfo.mode.toUpperCase()}</span>
                </div>
              )}
            </div>
          )}

          <div className="phase-rail">
            {phases.map((item, index) => {
              const state =
                phase === "blocked"
                  ? item.id === phases[Math.max(0, phaseIndex)].id
                    ? "blocked"
                    : "pending"
                  : index < phaseIndex
                    ? "complete"
                    : index === phaseIndex
                      ? "active"
                      : "pending";
              return (
                <div className={`phase-step ${state}`} key={item.id}>
                  <span className="phase-index">{index + 1}</span>
                  <span>{item.label}</span>
                </div>
              );
            })}
          </div>

          <div className="ai-grid">
            <div className="ai-stream-panel">
              <div className="ai-panel-head">
                <div className="card-title-wrap">
                  <span className="card-icon">
                    <Icon name="brain" size={17} />
                  </span>
                  <div>
                    <h3 className="card-title">Thinking &amp; actions</h3>
                    <p className="card-subtitle">
                      Model reasoning, plans, retries, tool calls, and learning updates as they happen.
                    </p>
                  </div>
                </div>
                {streaming && (
                  <span className="live-chip">
                    <span className="live-dot" /> LIVE
                  </span>
                )}
              </div>

              {streamError && <ErrorBox message={streamError} />}

              <div className="ai-feed" aria-live="polite">
                {feed.length === 0 && (
                  <div className="ai-waiting">
                    <Spinner label={busy ? "Running simulation flash…" : "Session queued…"} />
                  </div>
                )}
                {feed.map((event) => (
                  <article className={`ai-event ai-event-${toneForEvent(event)}`} key={event.seq}>
                    <span className="ai-event-dot" />
                    <div className="ai-event-body">
                      <div className="ai-event-head">
                        <strong>{eventTitle(event)}</strong>
                        {typeof event.data.step === "number" && event.data.step > 0 && (
                          <span className="step-meta">step {event.data.step}</span>
                        )}
                        {typeof event.data.attempt === "number" && event.data.attempt > 0 && (
                          <span className="step-meta">attempt {event.data.attempt}</span>
                        )}
                      </div>
                      <p>{eventText(event)}</p>
                      {event.kind === "assistant" &&
                        Array.isArray(event.data.calls) &&
                        event.data.calls.length > 0 && (
                          <div className="call-chips">
                            {(event.data.calls as Array<{ name?: unknown }>).map((call, index) => (
                              <span className="call-chip" key={index}>
                                {safeText(call.name)}
                              </span>
                            ))}
                          </div>
                        )}
                      {event.kind === "tool_finished" && (
                        <pre className="ai-tool-result">
                          {JSON.stringify(event.data.result ?? {}, null, 2)}
                        </pre>
                      )}
                      {event.kind === "flash_learning" && event.data.ok !== false && (
                        <div className="call-chips">
                          <span className="call-chip">held-out {safeText(event.data.candidate_score)}</span>
                          <span className="call-chip">baseline {safeText(event.data.baseline_score)}</span>
                          <span className="call-chip">
                            {event.data.promoted === true ? "PROMOTED" : "CANDIDATE"}
                          </span>
                        </div>
                      )}
                    </div>
                  </article>
                ))}
              </div>
            </div>

            <aside className="ai-side-panel">
              <div className="ai-panel-head">
                <div className="card-title-wrap">
                  <span className="card-icon">
                    <Icon name="overview" size={17} />
                  </span>
                  <div>
                    <h3 className="card-title">Flow vitals</h3>
                    <p className="card-subtitle">Progress, attempts, model, and network telemetry.</p>
                  </div>
                </div>
              </div>

              <div className="ai-progress-wrap">
                <div className="ai-progress-label">
                  <span>{job.message || "Queued"}</span>
                  <strong>{progress}%</strong>
                </div>
                <ProgressBar value={progress} />
              </div>

              <dl className="ai-stats">
                <div>
                  <dt>Kind</dt>
                  <dd>{job.kind}</dd>
                </div>
                <div>
                  <dt>Mode</dt>
                  <dd>{phaseInfo?.mode ?? (busy ? "simulation" : "—")}</dd>
                </div>
                <div>
                  <dt>Attempt</dt>
                  <dd>
                    {phaseInfo
                      ? `${Math.max(1, attemptsSeen || phaseInfo.attempt)} / ${phaseInfo.maxAttempts}`
                      : "—"}
                  </dd>
                </div>
                <div>
                  <dt>Model</dt>
                  <dd className="mono">{modelFromEvents(events) || "waiting"}</dd>
                </div>
                <div>
                  <dt>Steps</dt>
                  <dd>{stepsFromEvents(events)}</dd>
                </div>
                <div>
                  <dt>Tokens</dt>
                  <dd>{tokensFromEvents(events)}</dd>
                </div>
                <div>
                  <dt>Started</dt>
                  <dd>{formatTime(job.started_at)}</dd>
                </div>
                <div>
                  <dt>Finished</dt>
                  <dd>{formatTime(job.finished_at)}</dd>
                </div>
              </dl>

              <div className="learning-card">
                <div className="learning-card-head">
                  <span className="card-icon">
                    <Icon name="brain" size={15} />
                  </span>
                  <strong>Neural network</strong>
                  {learning && (
                    <span className={`learning-state${learning.promoted ? " promoted" : ""}`}>
                      {learning.promoted ? "PROMOTED" : "CANDIDATE"}
                    </span>
                  )}
                </div>
                {learning ? (
                  <>
                    <div className="learning-bars">
                      <div className="learning-bar-row">
                        <span>Held-out accuracy</span>
                        <div className="learning-bar">
                          <span style={{ width: `${Math.round(learning.candidateScore * 100)}%` }} />
                        </div>
                        <strong>{(learning.candidateScore * 100).toFixed(0)}%</strong>
                      </div>
                      <div className="learning-bar-row">
                        <span>Baseline</span>
                        <div className="learning-bar baseline">
                          <span style={{ width: `${Math.round(learning.baselineScore * 100)}%` }} />
                        </div>
                        <strong>{(learning.baselineScore * 100).toFixed(0)}%</strong>
                      </div>
                    </div>
                    <dl className="learning-stats">
                      <div>
                        <dt>Training runs</dt>
                        <dd>{learning.trainingRuns}</dd>
                      </div>
                      <div>
                        <dt>Samples learned</dt>
                        <dd>{learning.totalSamples}</dd>
                      </div>
                      <div>
                        <dt>Parameters</dt>
                        <dd>{learning.parameterCount.toLocaleString()}</dd>
                      </div>
                      <div>
                        <dt>Loss</dt>
                        <dd>
                          {learning.lossStart !== null && learning.lossEnd !== null
                            ? `${learning.lossStart.toFixed(3)} → ${learning.lossEnd.toFixed(3)}`
                            : "—"}
                        </dd>
                      </div>
                      <div>
                        <dt>Weights</dt>
                        <dd className="mono">{learning.weightsSha256.slice(0, 12) || "—"}</dd>
                      </div>
                    </dl>
                    <p className="learning-note">{learning.reason}</p>
                  </>
                ) : (
                  <p className="learning-note">
                    The network updates after each simulation attempt. Real attempts stay separate
                    and promotion still needs held-out real samples.
                  </p>
                )}
              </div>

              {job.error && <ErrorBox message={job.error} />}

              {job.result && (
                <div className="ai-conclusion">
                  <div className="eyebrow">Conclusion</div>
                  <p>{safeText(job.result.final ?? job.result.error ?? "Session complete.")}</p>
                  <div className="foot-chips">
                    <span>{safeText(job.result.verification_level ?? "V0")}</span>
                    <span>{job.result.simulated ? "SIMULATED" : "REAL"}</span>
                    {typeof job.result.mode === "string" && <span>{job.result.mode.toUpperCase()}</span>}
                  </div>
                </div>
              )}

              <div className="ai-boundary">
                <Icon name="shield" size={15} />
                <span>
                  The model is advisory. Deterministic gates still decide every write, and real
                  writes wait for the exact operator phrase.
                </span>
              </div>
            </aside>
          </div>
        </section>
      )}
    </div>
  );
}

function modelFromEvents(events: SessionEvent[]): string {
  for (const event of [...events].reverse()) {
    if (event.kind === "agent_configured") {
      return `${safeText(event.data.provider)} / ${safeText(event.data.model)}`;
    }
  }
  return "";
}

function stepsFromEvents(events: SessionEvent[]): string {
  let max = 0;
  for (const event of events) {
    const step = event.data.step;
    if (typeof step === "number" && step > max) max = step;
  }
  return max > 0 ? String(max) : "—";
}

function tokensFromEvents(events: SessionEvent[]): string {
  for (const event of [...events].reverse()) {
    if (event.kind === "agent_finished") {
      return `${safeText(event.data.input_tokens ?? 0)} in / ${safeText(event.data.output_tokens ?? 0)} out`;
    }
  }
  return "—";
}
