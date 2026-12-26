import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiPost, streamJob } from "../api";
import { Button, ErrorBox, Pill, ProgressBar, Spinner, formatTime, safeText } from "../components";
import { Icon } from "../icons";
import type { DeviceEntry, DeviceListResult, Job, JobStreamEvent } from "../types";

type Phase = "detect" | "analyze" | "plan" | "verify" | "done" | "blocked";

interface SessionEvent extends JobStreamEvent {
  seq: number;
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
      return event.data.ok === false ? `Tool failed: ${safeText(event.data.name)}` : `Tool result: ${safeText(event.data.name)}`;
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
    default:
      return event.kind.replace(/_/g, " ");
  }
}

function toneForEvent(event: JobStreamEvent): string {
  if (event.kind === "tool_finished" && event.data.ok === false) return "bad";
  if (event.kind === "failed") return "bad";
  if (event.kind === "agent_finished" || event.kind === "finished") return "good";
  if (event.kind === "thinking") return "think";
  if (event.kind === "assistant") return "plan";
  if (event.kind.startsWith("tool")) return "tool";
  return "neutral";
}

function derivePhase(events: SessionEvent[], state: string): Phase {
  const kinds = new Set(events.map((event) => event.kind));
  if (state === "failed" || state === "cancelled") return "blocked";
  if (kinds.has("agent_finished") || state === "succeeded") {
    const last = [...events].reverse().find((event) => event.kind === "agent_finished");
    const text = last ? eventText(last).toLowerCase() : "";
    if (text.includes("blocked") || text.includes("missing") || text.includes("refuse")) return "blocked";
    return "done";
  }
  if (events.some((event) => event.kind === "tool_finished")) return "verify";
  if (events.some((event) => event.kind === "assistant")) return "plan";
  if (events.some((event) => event.kind === "thinking" || event.kind === "tool_started")) return "analyze";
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
      event.kind === "failed",
  );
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
  const seqRef = useRef(0);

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

  const busy = job !== null && !TERMINAL_KINDS.has(job.state) && job.state !== "succeeded" && job.state !== "failed" && job.state !== "cancelled";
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
          setJob((current) => (current ? { ...current, state: "failed", error: safeText(event.data.error) } : current));
        }
        if (event.kind === "finished") {
          const state = typeof event.data.state === "string" ? event.data.state : "succeeded";
          setJob((current) =>
            current
              ? {
                  ...current,
                  state: state === "failed" ? "failed" : state === "cancelled" ? "cancelled" : "succeeded",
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
        headers: { "X-Cairn-Token": document.querySelector<HTMLMetaElement>('meta[name="cairn-token"]')?.content ?? "" },
      })
        .then((response) => (response.ok ? response.json() : null))
        .then((payload: { job?: Job } | null) => {
          if (payload?.job) setJob(payload.job);
        })
        .catch(() => undefined);
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job, busy]);

  const phase = useMemo(() => derivePhase(events, job?.state ?? "queued"), [events, job?.state]);
  const feed = useMemo(() => visibleEvents(events), [events]);
  const progress = job?.progress ?? 0;

  async function startFlash() {
    if (!detected || !single) return;
    setStartError(null);
    setEvents([]);
    setJob(null);
    setStarting(true);
    try {
      const payload = await apiPost<{ job: Job }>("jobs", {
        kind: "flash_now",
        request: {
          simulate: simulatedRail.trim() || null,
          max_steps: Number(maxSteps) || 30,
        },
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
    { id: "analyze", label: "Analyze" },
    { id: "plan", label: "Plan" },
    { id: "verify", label: "Verify" },
    { id: "done", label: "Ready" },
  ];
  const phaseIndex = phases.findIndex((item) => item.id === phase);

  return (
    <div className="page flash-page">
      <header className="flash-hero">
        <div className="flash-hero-copy">
          <div className="eyebrow">AI-operated workbench</div>
          <h1>
            Plug in a device. <span className="gradient-text">Cairn thinks, checks, and prepares the flash.</span>
          </h1>
          <p className="lede">
            Cairn watches for a Fastboot device, lights the action when exactly one is present, and streams the
            configured model&apos;s thoughts, planning, tool calls, and safety gates. Real writes still stop for the
            exact operator confirmation.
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
        </div>

        <div className={`detect-orb${detected ? " detected" : ""}${detected && single ? " ready" : ""}`}>
          <span className="detect-ring ring-one" />
          <span className="detect-ring ring-two" />
          <span className="detect-ring ring-three" />
          <div className="detect-core">
            <Icon name="device" size={42} />
            <span className="detect-state">{detected ? (single ? "DEVICE DETECTED" : "MULTIPLE DEVICES") : "SCANNING"}</span>
            <span className="detect-sub">{lastScan ? `last scan ${formatTime(lastScan)}` : "waiting for USB"}</span>
          </div>
          {simulatedRail.trim() && <span className="detect-sim">SIMULATED TRANSCRIPT</span>}
        </div>
      </header>

      {detectError && <ErrorBox message={detectError} />}

      <section className="flash-device-row">
        <div className={`device-slot${detected ? " online" : ""}`}>
          <div className="device-slot-head">
            <span className="status-dot" />
            <strong>{detected ? (single ? "One device ready" : `${devices.length} devices found`) : "No device yet"}</strong>
            {simulatedRail.trim() && <Pill value="SIMULATED" />}
          </div>
          {primaryDevice ? (
            <div className="device-slot-body">
              <span className="mono">{primaryDevice.id}</span>
              <span className="muted">{primaryDevice.state} · {primaryDevice.transport}</span>
            </div>
          ) : (
            <p className="muted">Use USB with Fastboot enabled, or enter a transcript path for a synthetic demo.</p>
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
            <strong>{busy ? "AI session in progress" : detected && single ? "Device detected — start AI flash" : detected ? "Choose exactly one device" : "Waiting for a device…"}</strong>
            <small>{detected && single ? "Model reads evidence, checks gates, and prepares the approved plan." : "The button glows green only when Cairn sees exactly one device."}</small>
          </span>
          <Icon name="arrow" size={18} />
        </button>
      </section>

      {startError && <ErrorBox message={startError} />}

      {job && (
        <section className="ai-session">
          <div className="ai-session-head">
            <div>
              <div className="eyebrow">Live AI session</div>
              <h2>Job {job.id.slice(0, 8)}</h2>
            </div>
            <div className="ai-session-meta">
              <Pill value={job.state} />
              {streaming && <span className="live-dot" title="Streaming" />}
              {busy && (
                <Button variant="secondary" icon="stop" onClick={() => void cancel()}>
                  Stop at safe checkpoint
                </Button>
              )}
            </div>
          </div>

          <div className="phase-rail">
            {phases.map((item, index) => {
              const state = phase === "blocked" ? (item.id === phases[Math.max(0, phaseIndex)].id ? "blocked" : "pending") : index < phaseIndex ? "complete" : index === phaseIndex ? "active" : "pending";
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
                  <span className="card-icon"><Icon name="brain" size={17} /></span>
                  <div>
                    <h3 className="card-title">Thinking &amp; actions</h3>
                    <p className="card-subtitle">Model reasoning, plans, and each tool call as it happens.</p>
                  </div>
                </div>
                {streaming && <span className="live-chip"><span className="live-dot" /> LIVE</span>}
              </div>

              {streamError && <ErrorBox message={streamError} />}

              <div className="ai-feed" aria-live="polite">
                {feed.length === 0 && (
                  <div className="ai-waiting">
                    <Spinner label={busy ? "Waiting for the model to think…" : "Session queued…"} />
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
                      </div>
                      <p>{eventText(event)}</p>
                      {event.kind === "assistant" && Array.isArray(event.data.calls) && event.data.calls.length > 0 && (
                        <div className="call-chips">
                          {(event.data.calls as Array<{ name?: unknown }>).map((call, index) => (
                            <span className="call-chip" key={index}>{safeText(call.name)}</span>
                          ))}
                        </div>
                      )}
                      {event.kind === "tool_finished" && (
                        <pre className="ai-tool-result">{JSON.stringify(event.data.result ?? {}, null, 2)}</pre>
                      )}
                    </div>
                  </article>
                ))}
              </div>
            </div>

            <aside className="ai-side-panel">
              <div className="ai-panel-head">
                <div className="card-title-wrap">
                  <span className="card-icon"><Icon name="overview" size={17} /></span>
                  <div>
                    <h3 className="card-title">Session vitals</h3>
                    <p className="card-subtitle">Progress and model telemetry.</p>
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
                <div><dt>Kind</dt><dd>{job.kind}</dd></div>
                <div><dt>Model</dt><dd className="mono">{modelFromEvents(events) || "waiting"}</dd></div>
                <div><dt>Steps</dt><dd>{stepsFromEvents(events)}</dd></div>
                <div><dt>Tokens</dt><dd>{tokensFromEvents(events)}</dd></div>
                <div><dt>Started</dt><dd>{formatTime(job.started_at)}</dd></div>
                <div><dt>Finished</dt><dd>{formatTime(job.finished_at)}</dd></div>
              </dl>

              {job.error && <ErrorBox message={job.error} />}

              {job.result && (
                <div className="ai-conclusion">
                  <div className="eyebrow">Conclusion</div>
                  <p>{safeText(job.result.final ?? job.result.error ?? "Session complete.")}</p>
                  <div className="foot-chips">
                    <span>{safeText(job.result.verification_level ?? "V0")}</span>
                    <span>{job.result.simulated ? "SIMULATED" : "EVIDENCE"}</span>
                  </div>
                </div>
              )}

              <div className="ai-boundary">
                <Icon name="shield" size={15} />
                <span>The model is advisory. Deterministic gates still decide every write, and real writes wait for the exact operator phrase.</span>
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
