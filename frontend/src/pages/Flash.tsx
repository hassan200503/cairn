import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties } from "react";
import { createPortal } from "react-dom";
import { apiPost, fetchPolicy, streamJob } from "../api";
import { Button, ErrorBox, Pill, ProgressBar, Spinner, formatTime, safeText } from "../components";
import { Icon } from "../icons";
import type {
  DeviceEntry,
  DeviceListResult,
  FlashAutoProfile,
  FlashAutoResult,
  Job,
  JobStreamEvent,
  MindSnapshot,
  PolicyInfo,
  ResolutionInfo,
  SamsungDetection,
} from "../types";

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
  maxSampleWeight: number;
  weightedSamples: number;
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
  if (event.kind === "flash_progress") {
    return `${safeText(data.message ?? "Flash progress")} (${safeText(data.percent ?? 0)}%)`;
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
  if (event.kind === "provider_error") {
    return `Model call failed: ${safeText(data.error)}. No tool ran in that step.`;
  }
  if (event.kind === "flash_fallback") {
    return `Model unavailable (${safeText(data.reason)}). Running the deterministic simulation rehearsal.`;
  }
  if (event.kind === "flash_learning") {
    if (data.ok === false) return `Learning update failed: ${safeText(data.error)}`;
    return `Trained on ${safeText(data.training_samples)} samples. Held-out candidate ${safeText(data.candidate_score)} vs baseline ${safeText(data.baseline_score)}. ${safeText(data.reason)}`;
  }
  if (event.kind === "mind_state") {
    const blocker = data.active_blocker as Record<string, unknown> | null | undefined;
    if (blocker && typeof blocker.code === "string") {
      return `Self-observation: ${safeText(blocker.code)} — ${safeText(blocker.summary)}`;
    }
    return `Self-observation: verdict ${safeText(data.verdict)} (confidence ${safeText(data.confidence)}).`;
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
    case "flash_progress":
      return event.data.mode === "real" ? "Real flash progress" : "Simulation progress";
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
    case "provider_error":
      return "Model provider error";
    case "flash_fallback":
      return "Deterministic simulation fallback";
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
  if (event.kind === "provider_error") return "bad";
  if (event.kind === "flash_fallback") return "learn";
  if (event.kind === "flash_learning") return event.data.ok === false ? "bad" : "learn";
  if (event.kind === "flash_progress") return "flow";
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
      event.kind !== "mind_state" &&
      (event.kind === "thinking" ||
      event.kind === "assistant" ||
      event.kind === "tool_started" ||
      event.kind === "tool_finished" ||
      event.kind === "agent_started" ||
      event.kind === "agent_configured" ||
      event.kind === "agent_finished" ||
      event.kind === "failed" ||
      event.kind === "flash_phase" ||
      event.kind === "flash_progress" ||
      event.kind === "flash_retry" ||
      event.kind === "provider_error" ||
      event.kind === "flash_fallback" ||
      event.kind === "flash_learning" ||
        event.kind === "flash_real_result" ||
        event.kind === "tool_retry"),
  );
}

function latestMind(events: SessionEvent[], result: Record<string, unknown> | null): MindSnapshot | null {
  for (const event of [...events].reverse()) {
    if (event.kind === "mind_state") return event.data as MindSnapshot;
  }
  const payload = result?.mind;
  return payload && typeof payload === "object" ? (payload as MindSnapshot) : null;
}

function resolutionFrom(result: Record<string, unknown> | null): ResolutionInfo | null {
  const payload = result?.resolution;
  return payload && typeof payload === "object" ? (payload as ResolutionInfo) : null;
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
    maxSampleWeight: Number(data.max_sample_weight ?? 1),
    weightedSamples: Number(data.weighted_samples ?? 0),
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
          sub: "The gated write completed. Verification stays at the reported level (V0); FRP is never bypassed.",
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
  const [autoInfo, setAutoInfo] = useState<FlashAutoResult | null>(null);
  const [autoError, setAutoError] = useState<string | null>(null);
  const [autoSaving, setAutoSaving] = useState(false);
  const [samsungProbe, setSamsungProbe] = useState<SamsungDetection | null>(null);
  const [profileForm, setProfileForm] = useState<FlashAutoProfile>({
    enabled: true,
    platform: "samsung",
    operation: "wipe",
    heimdall: "",
    plan: "",
    pit: "",
    device_model: "",
    device_binary_floor: 0,
    token: "",
    key: "",
  });
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [simulationId, setSimulationId] = useState<string | null>(null);
  const [simulationExpiry, setSimulationExpiry] = useState<string | null>(null);
  const [approveError, setApproveError] = useState<string | null>(null);
  const [approving, setApproving] = useState(false);
  const [realStarting, setRealStarting] = useState(false);
  const seqRef = useRef(0);
  const autoStartedRef = useRef<string | null>(null);
  const resultFetchedRef = useRef<string | null>(null);

  useEffect(() => {
    void fetchPolicy()
      .then(setPolicy)
      .catch(() => setPolicy(null));
  }, []);

  const loadAuto = useCallback(async () => {
    setAutoError(null);
    try {
      const payload = await apiPost<FlashAutoResult>("flash_auto", { action: "get" });
      setAutoInfo(payload);
      if (payload.profile) {
        setProfileForm((current) => ({
          ...current,
          ...payload.profile,
          platform: payload.profile?.platform ?? "samsung",
          operation: payload.profile?.operation ?? "wipe",
          device_binary_floor: payload.profile?.device_binary_floor ?? 0,
        }));
      }
    } catch (error) {
      setAutoError(error instanceof Error ? error.message : "Cannot load the auto-flash profile");
    }
  }, []);

  useEffect(() => {
    void loadAuto();
  }, [loadAuto]);

  const scan = useCallback(async () => {
    setDetectError(null);
    try {
      const usingTranscript = simulatedRail.trim().length > 0;
      const payload = await apiPost<DeviceListResult>("devices", {
        simulate: simulatedRail.trim() || null,
        detect_samsung: !usingTranscript,
      });
      setDevices(payload.devices ?? []);
      setSamsungProbe(payload.samsung ?? null);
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
    const timer = window.setInterval(() => void scan(), 1500);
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
  const samsungDownload =
    devices.find((device) => device.transport === "samsung-download") ?? null;
  const autoPreflight = autoInfo?.preflight ?? null;
  const profileReady =
    autoInfo?.configured === true &&
    autoInfo.profile?.enabled === true &&
    autoPreflight?.simulation_ready === true;
  const usingProfileFlow =
    samsungDownload !== null && profileReady && simulatedRail.trim().length === 0;
  const realAllowed = policy?.enabled === true;
  const needsConsent = autoPreflight?.operation === "wipe" || autoPreflight?.plan_wipe === true;
  const expectedPhrase =
    autoPreflight?.confirmation_phrase ?? policy?.confirmation_phrase ?? "I ACCEPT A REAL DEVICE WRITE";
  const expectedConsent = autoPreflight?.consent_sentence ?? "";

  useEffect(() => {
    if (!samsungDownload) {
      autoStartedRef.current = null;
      return;
    }
    if (simulatedRail.trim()) return;
    if (!usingProfileFlow || devices.length !== 1) return;
    if (busy || starting || confirmOpen || approving) return;
    if (autoStartedRef.current === samsungDownload.id) return;
    autoStartedRef.current = samsungDownload.id;
    setStartError(null);
    setEvents([]);
    setJob(null);
    setSimulationId(null);
    setConfirmOpen(false);
    setApproveError(null);
    setRealStarting(false);
    setStarting(true);
    void (async () => {
      try {
        const payload = await apiPost<{ job: Job }>("jobs", {
          kind: "flash_flow",
          request: {
            use_profile: true,
            max_steps: Number(maxSteps) || 30,
            max_attempts: Number(maxAttempts) || 3,
          },
        });
        seqRef.current = 0;
        setJob(payload.job);
      } catch (error) {
        setStartError(error instanceof Error ? error.message : "Cannot start the simulation flash");
      } finally {
        setStarting(false);
      }
    })();
  }, [
    samsungDownload,
    usingProfileFlow,
    devices.length,
    simulatedRail,
    busy,
    starting,
    confirmOpen,
    approving,
    maxSteps,
    maxAttempts,
  ]);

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

  // Once the stream reports a terminal state, fetch the job once for its result.
  useEffect(() => {
    if (!job || job.kind !== "flash_flow") return;
    if (job.state !== "succeeded" && job.state !== "failed" && job.state !== "cancelled") return;
    if (job.result) return;
    if (resultFetchedRef.current === job.id) return;
    resultFetchedRef.current = job.id;
    void fetch(`/api/jobs/${encodeURIComponent(job.id)}`, {
      headers: {
        "X-Cairn-Token":
          document.querySelector<HTMLMetaElement>('meta[name="cairn-token"]')?.content ?? "",
      },
    })
      .then((response) => (response.ok ? response.json() : null))
      .then((payload: { job?: Job } | null) => {
        if (payload?.job) {
          setJob((current) => (current && current.id === payload.job?.id ? payload.job : current));
        }
      })
      .catch(() => undefined);
  }, [job]);

  // Lock page scroll while the real-write confirmation dialog is open.
  useEffect(() => {
    if (!confirmOpen) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previous;
    };
  }, [confirmOpen]);

  // A passed simulation opens the confirmation dialog for the real phase.
  useEffect(() => {
    if (!job || job.kind !== "flash_flow" || !job.result) return;
    const result = job.result;
    if (
      job.state === "succeeded" &&
      result.mode === "simulation" &&
      typeof result.simulation_id === "string" &&
      simulationId !== result.simulation_id
    ) {
      setSimulationId(result.simulation_id);
      setSimulationExpiry(
        typeof result.simulation_expires_at === "string" ? result.simulation_expires_at : null,
      );
      setApproveError(null);
      setConfirmOpen(true);
    }
  }, [job, simulationId]);

  const phaseInfo = useMemo(() => lastPhase(events), [events]);
  const phase = useMemo(
    () => derivePhase(phaseInfo, events, job?.state ?? "queued"),
    [phaseInfo, events, job?.state],
  );
  const feed = useMemo(() => visibleEvents(events), [events]);
  const mind = useMemo(() => latestMind(events, job?.result ?? null), [events, job]);
  const progress = job?.progress ?? 0;
  const realStageProgress = useMemo(() => {
    for (const event of [...events].reverse()) {
      if (event.kind !== "flash_progress" || event.data.mode !== "real") continue;
      const percent = Number(event.data.percent);
      if (!Number.isFinite(percent)) continue;
      return {
        percent: Math.max(0, Math.min(100, Math.round(percent))),
        message: typeof event.data.message === "string" ? event.data.message : "",
      };
    }
    return null;
  }, [events]);
  const simulationDone =
    events.some(
      (event) =>
        event.kind === "flash_phase" &&
        event.data.phase === "simulate" &&
        event.data.state === "succeeded",
    ) || job?.result?.simulated_succeeded === true;
  const simulationBlocked =
    (phaseInfo?.phase === "simulate" && phaseInfo.state === "blocked") ||
    phaseInfo?.phase === "blocked";
  const realDone =
    job?.result?.real_succeeded === true ||
    (phaseInfo?.phase === "real" && phaseInfo.state === "succeeded");
  const realBlocked = phaseInfo?.phase === "real" && phaseInfo.state === "blocked";
  const realRunning =
    realStarting ||
    (phaseInfo?.phase === "real" && phaseInfo.state === "running") ||
    (phase === "real" && busy);
  const simulationActive =
    starting ||
    phase === "simulate" ||
    (busy && phase === "detect" && !realStarting);
  const simulationPercent = simulationDone
    ? 100
    : simulationActive || simulationBlocked
      ? Math.max(1, Math.min(99, Math.round((Math.max(0, progress) / 70) * 100)))
      : 0;
  const realPercent = realDone
    ? 100
    : realStageProgress
      ? realStageProgress.percent
      : realRunning
        ? Math.max(1, Math.min(99, Math.round(((Math.max(0, progress) - 78) / 22) * 100)))
        : 0;
  const detectionPercent = detected ? (single ? 100 : 50) : 0;
  const activeStage: "detected" | "simulation" | "real" =
    realRunning || realDone || realBlocked
      ? "real"
      : simulationActive || simulationDone || simulationBlocked
        ? "simulation"
        : "detected";
  const activeStagePercent =
    activeStage === "real"
      ? realPercent
      : activeStage === "simulation"
        ? simulationPercent
        : detectionPercent;
  const activeStageLabel =
    activeStage === "real"
      ? "Real flash"
      : activeStage === "simulation"
        ? "Simulation flash"
        : "Detected";
  const banner = useMemo(() => {
    if (realStarting && !phaseInfo) {
      return {
        label: "Starting real flash",
        tone: "real" as const,
        sub: "Operator approved. Host driver preflight and the gated wipe are starting now.",
      };
    }
    return bannerFor(phaseInfo, starting, busy, job);
  }, [realStarting, phaseInfo, starting, busy, job]);

  useEffect(() => {
    if (!realStarting) return;
    if (phaseInfo?.phase === "real" || (job !== null && !busy)) {
      setRealStarting(false);
    }
  }, [realStarting, phaseInfo, job, busy]);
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

  async function startFlash() {
    if (!detected || !single) return;
    setStartError(null);
    setEvents([]);
    setJob(null);
    setRealStarting(false);
    setStarting(true);
    setSimulationId(null);
    setConfirmOpen(false);
    const request: Record<string, unknown> = {
      max_steps: Number(maxSteps) || 30,
      max_attempts: Number(maxAttempts) || 3,
    };
    if (usingProfileFlow) {
      request.use_profile = true;
    } else {
      request.simulate = simulatedRail.trim() || null;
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

  async function approveReal() {
    if (!simulationId || !usingProfileFlow || approving) return;
    setApproveError(null);
    setStartError(null);
    setApproving(true);
    setRealStarting(true);
    try {
      // Re-read the server preflight immediately before the click is committed,
      // so the exact statements and policy state cannot come from stale page data.
      const fresh = await apiPost<FlashAutoResult>("flash_auto", { action: "get" });
      setAutoInfo(fresh);
      if (fresh.policy?.enabled !== true) {
        throw new Error(
          "Real execution is disabled in this Cairn session. Open Cairn Workbench from the installed shortcut, or run cairn ui --enable-real-execution, then rerun the simulation.",
        );
      }
      const preflight = fresh.preflight;
      const blockers = preflight?.blocking ?? [];
      if (!preflight?.real_ready || blockers.length > 0) {
        throw new Error(
          blockers.length > 0
            ? `Preflight blockers: ${blockers.join(" | ")}`
            : "The server preflight is not ready for the real phase.",
        );
      }
      const phrase = (preflight.confirmation_phrase ?? fresh.policy.confirmation_phrase ?? "").trim();
      if (!phrase) throw new Error("The server preflight has no confirmation phrase.");
      const request: Record<string, unknown> = {
        use_profile: true,
        real: true,
        simulation_id: simulationId,
        confirmation: phrase,
        max_steps: Number(maxSteps) || 30,
        max_attempts: Number(maxAttempts) || 3,
      };
      const freshNeedsConsent =
        preflight.operation === "wipe" || preflight.plan_wipe === true;
      if (freshNeedsConsent) {
        const consent = (preflight.consent_sentence ?? "").trim();
        if (!consent) throw new Error("The server preflight has no wipe consent sentence.");
        request.consent = consent;
      }
      const payload = await apiPost<{ job: Job }>("jobs", {
        kind: "flash_flow",
        request,
      });
      setEvents([]);
      seqRef.current = 0;
      resultFetchedRef.current = null;
      setJob(payload.job);
      setConfirmOpen(false);
    } catch (error) {
      setRealStarting(false);
      setApproveError(error instanceof Error ? error.message : "Cannot start the real flash");
    } finally {
      setApproving(false);
    }
  }

  async function saveProfile() {
    setAutoError(null);
    setAutoSaving(true);
    try {
      const payload = await apiPost<FlashAutoResult>("flash_auto", {
        action: "save",
        ...profileForm,
        device_binary_floor: Number(profileForm.device_binary_floor) || 0,
      });
      setAutoInfo(payload);
      setAutoError(null);
    } catch (error) {
      setAutoError(error instanceof Error ? error.message : "Cannot save the auto-flash profile");
    } finally {
      setAutoSaving(false);
    }
  }

  async function clearProfile() {
    setAutoError(null);
    setAutoSaving(true);
    try {
      const payload = await apiPost<FlashAutoResult>("flash_auto", { action: "clear" });
      setAutoInfo(payload);
    } catch (error) {
      setAutoError(error instanceof Error ? error.message : "Cannot clear the auto-flash profile");
    } finally {
      setAutoSaving(false);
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
            For a configured Samsung phone in Download Mode, plugging it in is enough: Cairn
            detects it, starts the simulation flash with live model reasoning, then asks for your
            approval. After approval the gated real phase runs end to end. Real writes still need
            the local policy, exact confirmation, typed wipe consent, a TRUE verdict, and an
            approval token. Screen-lock removal is a factory reset, never an FRP bypass.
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
            <summary>Samsung auto-flash profile, simulation inputs and real-write gate</summary>
            <div className={`real-gate-card${profileReady ? " enabled" : ""}`}>
              <div className="real-gate-head">
                <div>
                  <strong>Samsung Download Mode auto-flash profile</strong>
                  <p>
                    Save the pinned Heimdall, plan, PIT, device readings, approval token and key.
                    When exactly one Samsung Download Mode device is present and this profile is
                    ready, Cairn detects it and starts the simulation flash automatically.
                  </p>
                </div>
                <Pill
                  value={
                    profileReady
                      ? "PROFILE READY"
                      : autoInfo?.configured
                        ? "PROFILE BLOCKED"
                        : "NO PROFILE"
                  }
                />
              </div>
              {autoError && <ErrorBox message={autoError} />}
              <div className="flash-advanced-grid">
                <label className="field">
                  <span className="field-label">Operation</span>
                  <select
                    className="input"
                    value={profileForm.operation}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, operation: event.target.value }))
                    }
                  >
                    <option value="wipe">wipe (erase userdata)</option>
                    <option value="flash">flash (Samsung plan)</option>
                  </select>
                </label>
                <label className="field">
                  <span className="field-label">Device model</span>
                  <input
                    className="input mono"
                    value={profileForm.device_model}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, device_model: event.target.value }))
                    }
                    placeholder="A065F"
                  />
                </label>
                <label className="field">
                  <span className="field-label">Heimdall binary</span>
                  <input
                    className="input mono"
                    value={profileForm.heimdall}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, heimdall: event.target.value }))
                    }
                    placeholder="C:/tools/heimdall-v2/heimdall.exe"
                  />
                </label>
                <label className="field">
                  <span className="field-label">Device binary floor (SR-022)</span>
                  <input
                    className="input mono"
                    type="number"
                    min={1}
                    value={profileForm.device_binary_floor}
                    onChange={(event) =>
                      setProfileForm((current) => ({
                        ...current,
                        device_binary_floor: Number(event.target.value) || 0,
                      }))
                    }
                  />
                </label>
                <label className="field">
                  <span className="field-label">Samsung plan path</span>
                  <input
                    className="input mono"
                    value={profileForm.plan}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, plan: event.target.value }))
                    }
                    placeholder="C:/tools/plan.json"
                  />
                </label>
                <label className="field">
                  <span className="field-label">PIT dump path</span>
                  <input
                    className="input mono"
                    value={profileForm.pit}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, pit: event.target.value }))
                    }
                    placeholder="C:/tools/pit.txt"
                  />
                </label>
                <label className="field">
                  <span className="field-label">Approval token path</span>
                  <input
                    className="input mono"
                    value={profileForm.token}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, token: event.target.value }))
                    }
                    placeholder="C:/tools/approval_token.json"
                  />
                </label>
                <label className="field">
                  <span className="field-label">Approval key path</span>
                  <input
                    className="input mono"
                    value={profileForm.key}
                    onChange={(event) =>
                      setProfileForm((current) => ({ ...current, key: event.target.value }))
                    }
                    placeholder="C:/tools/approval.key"
                  />
                </label>
              </div>
              <label className="real-gate-toggle">
                <input
                  type="checkbox"
                  checked={profileForm.enabled}
                  onChange={(event) =>
                    setProfileForm((current) => ({ ...current, enabled: event.target.checked }))
                  }
                />
                <span>Enable automatic detection and simulation for this profile</span>
              </label>
              <div className="flash-config-row">
                <Button
                  variant="secondary"
                  icon="shield"
                  loading={autoSaving}
                  onClick={() => void saveProfile()}
                >
                  Save profile
                </Button>
                <Button
                  variant="secondary"
                  icon="refresh"
                  loading={autoSaving}
                  onClick={() => void loadAuto()}
                >
                  Recheck profile
                </Button>
                <Button
                  variant="secondary"
                  icon="close"
                  loading={autoSaving}
                  onClick={() => void clearProfile()}
                >
                  Clear profile
                </Button>
              </div>
              {samsungProbe && (
                <p className="real-gate-note">
                  Samsung detection: {samsungProbe.detail ?? "unknown"}
                </p>
              )}
              {autoPreflight && (
                <div className="auto-preflight">
                  {autoPreflight.checks?.map((check) => (
                    <div className={`auto-check${check.ok ? " ok" : " bad"}`} key={check.name}>
                      <span>{check.name}</span>
                      <p>{check.detail}</p>
                    </div>
                  ))}
                  {autoPreflight.blocking && autoPreflight.blocking.length > 0 && (
                    <p className="real-gate-note">
                      Blocking: {autoPreflight.blocking.join(" | ")}
                    </p>
                  )}
                  {autoPreflight.remedy && (
                    <div className="remedy-box">
                      <strong>
                        Next safe action: {safeText(autoPreflight.remedy.title)}
                      </strong>
                      {autoPreflight.remedy.summary && (
                        <p>{safeText(autoPreflight.remedy.summary)}</p>
                      )}
                      {autoPreflight.remedy.steps && autoPreflight.remedy.steps.length > 0 && (
                        <ol>
                          {autoPreflight.remedy.steps.map((step, index) => (
                            <li key={index}>{safeText(step)}</li>
                          ))}
                        </ol>
                      )}
                      <span className="remedy-citations">
                        {autoPreflight.remedy.retryable === false
                          ? "Do not retry the same command."
                          : "Bounded retry is allowed."}
                        {" "}
                        Citations:{" "}
                        {(autoPreflight.remedy.citations ?? ["UNKNOWN"]).join(", ")}
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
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

        <div
          className={`detect-orb${detected ? " detected" : ""}${detected && single ? " ready" : ""}${activeStage === "simulation" ? " sim" : ""}${activeStage === "real" ? " real" : ""}${realBlocked || simulationBlocked ? " blocked" : ""}${realDone ? " done" : ""}`}
          style={{ "--orb-progress": `${activeStagePercent}%` } as CSSProperties}
          aria-label="Flash progress"
        >
          <span className="detect-ring ring-one" />
          <span className="detect-ring ring-two" />
          <span className="detect-ring ring-three" />
          <span className="detect-progress-ring" aria-hidden="true" />
          <div className="detect-core">
            <Icon name="device" size={26} />
            <span className="detect-state">
              {detected ? (single ? "DEVICE DETECTED" : "MULTIPLE DEVICES") : "SCANNING"}
            </span>
            <span className="detect-percent">{activeStagePercent}%</span>
            <span className="detect-stage">{activeStageLabel}</span>
            <div className="detect-steps">
              <span
                className={`detect-step${activeStage === "detected" ? " active" : ""}${detectionPercent === 100 ? " done" : ""}`}
              >
                <span>Detected</span>
                <b>{detectionPercent}%</b>
              </span>
              <span
                className={`detect-step${activeStage === "simulation" ? " active" : ""}${simulationPercent === 100 ? " done" : ""}`}
              >
                <span>Simulation flash</span>
                <b>{simulationPercent}%</b>
              </span>
              <span
                className={`detect-step${activeStage === "real" ? " active" : ""}${realPercent === 100 ? " done" : ""}`}
              >
                <span>Real flash</span>
                <b>{realPercent}%</b>
              </span>
            </div>
            <span className="detect-sub">
              {lastScan ? `last scan ${formatTime(lastScan)}` : "waiting for USB"}
            </span>
          </div>
          {simulatedRail.trim() && <span className="detect-sim">SIMULATED TRANSCRIPT</span>}
        </div>
      </header>

      {detectError && <ErrorBox message={detectError} />}

      <section className="flash-stage-board" aria-label="Flash stage progress">
        <div className={`flash-stage-card${detected ? " done" : " idle"}`}>
          <div className="flash-stage-head">
            <span className="flash-stage-index">1</span>
            <strong>Detected</strong>
            <span className="flash-stage-percent">{detectionPercent}%</span>
          </div>
          <ProgressBar value={detectionPercent} />
          <p>
            {detected
              ? single
                ? "Device detected in Download Mode"
                : "Choose exactly one device"
              : "Waiting for a device"}
          </p>
        </div>
        <div
          className={`flash-stage-card${
            simulationDone
              ? " done"
              : simulationBlocked
                ? " blocked"
                : simulationActive
                  ? " active"
                  : detected
                    ? " ready"
                    : " idle"
          }`}
        >
          <div className="flash-stage-head">
            <span className="flash-stage-index">2</span>
            <strong>Simulation flash</strong>
            <span className="flash-stage-percent">{simulationPercent}%</span>
          </div>
          <ProgressBar value={simulationPercent} />
          <p>
            {simulationDone
              ? "Simulation passed · V0"
              : simulationBlocked
                ? "Simulation blocked; see the stream"
                : simulationActive
                  ? job?.message || "Simulation flash running"
                  : detected
                    ? "Ready to simulate"
                    : "Starts after detection"}
          </p>
        </div>
        <div
          className={`flash-stage-card${
            realDone
              ? " done"
              : realBlocked
                ? " blocked"
                : realRunning
                  ? " active"
                  : simulationDone
                    ? " ready"
                    : " idle"
          }`}
        >
          <div className="flash-stage-head">
            <span className="flash-stage-index">3</span>
            <strong>Real flash</strong>
            <span className="flash-stage-percent">{realPercent}%</span>
          </div>
          <ProgressBar value={realPercent} />
          <p>
            {realDone
              ? "Real flash completed · V0; FRP is never bypassed"
              : realBlocked
                ? "Real flash blocked; see the stream"
                : realRunning
                  ? realStageProgress?.message || "Real flash starting now"
                  : simulationDone
                    ? "Ready for your click on Approve"
                    : "Waiting for simulation"}
          </p>
        </div>
      </section>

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
              {samsungProbe?.detail ??
                "Use USB with Fastboot or Samsung Download Mode enabled, or enter a transcript path for a synthetic demo."}
            </p>
          )}
          {samsungDownload && (
            <div className="device-slot-body">
              <span className="mono">Samsung Download Mode</span>
              <span className="muted">
                {usingProfileFlow
                  ? "Profile ready · simulation starts automatically"
                  : "Save a ready auto-flash profile to start automatically"}
              </span>
            </div>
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

              {mind && (
                <div className="mind-card">
                  <div className="mind-card-head">
                    <span className="card-icon">
                      <Icon name="brain" size={15} />
                    </span>
                    <strong>Cairn mind</strong>
                    <span className={`mind-verdict mind-verdict-${safeText(mind.verdict ?? "thinking")}`}>
                      {safeText(mind.verdict ?? "thinking").toUpperCase()}
                    </span>
                  </div>
                  <p className="mind-goal">{safeText(mind.goal || "Reach the operator gate safely.")}</p>
                  <dl className="mind-stats">
                    <div>
                      <dt>Phase</dt>
                      <dd>{safeText(mind.phase ?? "starting")}</dd>
                    </div>
                    <div>
                      <dt>Confidence</dt>
                      <dd>{Math.round((mind.confidence ?? 0) * 100)}%</dd>
                    </div>
                    <div>
                      <dt>Observed events</dt>
                      <dd>{safeText((mind as MindSnapshot & { events_observed?: number }).events_observed ?? "—")}</dd>
                    </div>
                    <div>
                      <dt>Level</dt>
                      <dd>{safeText(mind.verification_level ?? "V0")}</dd>
                    </div>
                  </dl>
                  {mind.active_blocker && (
                    <div className="mind-blocker">
                      <strong>{safeText(mind.active_blocker.code)}</strong>
                      <p>{safeText(mind.active_blocker.summary)}</p>
                      <span>
                        Citations:{" "}
                        {Array.isArray(mind.active_blocker.citations)
                          ? mind.active_blocker.citations.join(", ")
                          : "UNKNOWN"}
                      </span>
                    </div>
                  )}
                  {mind.next_action && (
                    <div className="mind-next">
                      <strong>Next safe action: {safeText(mind.next_action.title)}</strong>
                      {mind.next_action.steps && mind.next_action.steps.length > 0 && (
                        <ol>
                          {mind.next_action.steps.map((step, index) => (
                            <li key={index}>{safeText(step)}</li>
                          ))}
                        </ol>
                      )}
                      <span>
                        {mind.next_action.retryable === false
                          ? "Do not retry the failed call."
                          : "One bounded retry is allowed."}{" "}
                        Citations: {(mind.next_action.citations ?? ["UNKNOWN"]).join(", ")}
                      </span>
                    </div>
                  )}
                  {mind.reflections && mind.reflections.length > 0 && (
                    <p className="mind-reflection">{safeText(mind.reflections[mind.reflections.length - 1])}</p>
                  )}
                  <p className="mind-boundary">
                    Advisory only. Deterministic gates still decide every write.
                  </p>
                </div>
              )}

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
                      <div>
                        <dt>Priority samples</dt>
                        <dd>
                          {learning.weightedSamples} × {learning.maxSampleWeight.toFixed(1)}
                        </dd>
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
                  {(() => {
                    const resolution = resolutionFrom(job.result);
                    if (!resolution || !resolution.title) return null;
                    return (
                      <div className="remedy-box">
                        <strong>Next safe action: {safeText(resolution.title)}</strong>
                        {resolution.steps && resolution.steps.length > 0 && (
                          <ol>
                            {resolution.steps.map((step, index) => (
                              <li key={index}>{safeText(step)}</li>
                            ))}
                          </ol>
                        )}
                        <span className="remedy-citations">
                          {resolution.retryable === false
                            ? "Do not retry the same command."
                            : "Bounded retry is allowed."}{" "}
                          Citations: {(resolution.citations ?? ["UNKNOWN"]).join(", ")}
                        </span>
                      </div>
                    );
                  })()}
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

      {confirmOpen &&
        simulationId &&
        createPortal(
        <div
          className="flash-modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !approving) setConfirmOpen(false);
          }}
        >
          <div
            className="flash-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="flash-confirm-title"
          >
            <div className="flash-modal-head">
              <div>
                <div className="eyebrow">Simulation passed · V0</div>
                <h2 id="flash-confirm-title">Approve the real Samsung {autoPreflight?.operation ?? "wipe"}?</h2>
              </div>
              <Pill value="AWAITING APPROVAL" />
            </div>
            <p className="real-gate-note">
              The simulated rehearsal passed and issued a single-use grant. Clicking Approve
              records the exact confirmation phrase and wipe consent shown below and starts the
              deterministic gates. The model stays advisory and cannot supply gate material.
            </p>
            <dl className="ai-stats">
              <div>
                <dt>Operation</dt>
                <dd>{autoPreflight?.operation ?? "—"} · {autoPreflight?.required_tool ?? "samsung"}</dd>
              </div>
              <div>
                <dt>Device model</dt>
                <dd>{profileForm.device_model || "—"}</dd>
              </div>
              <div>
                <dt>Plan</dt>
                <dd>
                  {autoPreflight?.plan_model ?? "—"} / {autoPreflight?.csc_version ?? "—"}
                </dd>
              </div>
              <div>
                <dt>Approval binding</dt>
                <dd>{autoPreflight?.approval_state ?? "NOT_CHECKED"}</dd>
              </div>
              <div>
                <dt>Grant</dt>
                <dd className="mono">{simulationId.slice(0, 12)}…</dd>
              </div>
              <div>
                <dt>Expires</dt>
                <dd>{simulationExpiry ? formatTime(simulationExpiry) : "15 minutes"}</dd>
              </div>
            </dl>
            {autoPreflight?.blocking && autoPreflight.blocking.length > 0 && (
              <ErrorBox message={`Preflight blockers: ${autoPreflight.blocking.join(" | ")}`} />
            )}
            {!realAllowed && (
              <ErrorBox message="Real execution is disabled in this Cairn session. Open Cairn Workbench from the installed shortcut, or run cairn ui --enable-real-execution, then rerun the simulation to get a fresh grant." />
            )}
            <label className="field">
              <span className="field-label">Confirmation recorded by Approve click</span>
              <input className="input mono" value={expectedPhrase} readOnly />
            </label>
            {needsConsent && (
              <label className="field">
                <span className="field-label">Wipe consent recorded by Approve click</span>
                <input className="input mono" value={expectedConsent} readOnly />
              </label>
            )}
            {approveError && <ErrorBox message={approveError} />}
            <p className="real-gate-note">
              Screen-lock removal is a factory reset of userdata. FRP and account checks are
              never bypassed. Keep the phone in Download Mode until the real phase reports its
              result.
            </p>
            <div className="flash-modal-actions">
              <Button
                variant="secondary"
                onClick={() => setConfirmOpen(false)}
                disabled={approving}
              >
                Cancel
              </Button>
              <Button
                icon="flash"
                loading={approving}
                disabled={!realAllowed || !autoPreflight?.real_ready || approving}
                onClick={() => void approveReal()}
              >
                Approve real flash
              </Button>
            </div>
          </div>
        </div>,
        document.body,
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
