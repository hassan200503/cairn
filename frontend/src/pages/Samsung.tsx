import { useState } from "react";
import { apiPost } from "../api";
import {
  ArtifactSelect,
  Button,
  Card,
  CodeBlock,
  EmptyState,
  ErrorBox,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  StepList,
} from "../components";
import { useArtifacts, usePolicy } from "../hooks";
import type {
  SamsungApprovalResult,
  SamsungBudgetResult,
  SamsungExecuteResult,
  SamsungInspectResult,
  SamsungPitResult,
  SamsungPlanResult,
  SamsungRescueResult,
} from "../types";

export function SamsungPage() {
  const { artifacts, refresh } = useArtifacts();
  const { policy } = usePolicy();

  const [pitId, setPitId] = useState("");
  const [heimdall, setHeimdall] = useState("");
  const [pit, setPit] = useState<SamsungPitResult | null>(null);
  const [pitError, setPitError] = useState<string | null>(null);

  const [packageIds, setPackageIds] = useState({
    bl: "",
    ap: "",
    cp: "",
    csc: "",
    home_csc: "",
  });
  const [inspect, setInspect] = useState<SamsungInspectResult | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [heimdallVersion, setHeimdallVersion] = useState("v2.1.0");
  const [plan, setPlan] = useState<SamsungPlanResult | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [planId, setPlanId] = useState("");
  const [alreadyFlashed, setAlreadyFlashed] = useState("");
  const [budget, setBudget] = useState<SamsungBudgetResult | null>(null);
  const [budgetError, setBudgetError] = useState<string | null>(null);
  const [rescue, setRescue] = useState<SamsungRescueResult | null>(null);
  const [rescueError, setRescueError] = useState<string | null>(null);
  const [rescueStrategy, setRescueStrategy] = useState("auto");
  const [rescueUserdataSize, setRescueUserdataSize] = useState("");
  const [rescueFactoryReset, setRescueFactoryReset] = useState("unknown");

  const [keyId, setKeyId] = useState("");
  const [tokenId, setTokenId] = useState("");
  const [operator, setOperator] = useState("");
  const [reason, setReason] = useState("");
  const [deviceModel, setDeviceModel] = useState("");
  const [binaryFloor, setBinaryFloor] = useState("");
  const [consent, setConsent] = useState("");
  const [approval, setApproval] = useState<SamsungApprovalResult | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);

  const [real, setReal] = useState(false);
  const [confirmation, setConfirmation] = useState("");
  const [stopAfter, setStopAfter] = useState("");
  const [execute, setExecute] = useState<SamsungExecuteResult | null>(null);
  const [executeError, setExecuteError] = useState<string | null>(null);
  const [wipe, setWipe] = useState<SamsungExecuteResult | null>(null);
  const [wipeError, setWipeError] = useState<string | null>(null);
  const [loading, setLoading] = useState<string | null>(null);

  function packageBody(): Record<string, unknown> {
    const body: Record<string, unknown> = {};
    if (packageIds.bl) body.bl_artifact = packageIds.bl;
    if (packageIds.ap) body.ap_artifact = packageIds.ap;
    if (packageIds.cp) body.cp_artifact = packageIds.cp;
    if (packageIds.csc) body.csc_artifact = packageIds.csc;
    if (packageIds.home_csc) body.home_csc_artifact = packageIds.home_csc;
    return body;
  }

  async function runStep(name: string, body: Record<string, unknown>) {
    setLoading(name);
    try {
      return await apiPost<Record<string, unknown>>("samsung", body);
    } finally {
      setLoading(null);
    }
  }

  async function readPit() {
    setPitError(null);
    setPit(null);
    try {
      const body: Record<string, unknown> = { action: "pit" };
      if (pitId) body.pit_artifact = pitId;
      else if (heimdall) body.heimdall = heimdall;
      else {
        setPitError("Choose a PIT artifact or supply a Heimdall path.");
        return;
      }
      setPit((await runStep("pit", body)) as SamsungPitResult);
    } catch (err) {
      setPitError(err instanceof Error ? err.message : "PIT read failed");
    }
  }

  async function inspectPackage() {
    setInspectError(null);
    setInspect(null);
    try {
      setInspect(
        (await runStep("inspect", { action: "inspect", ...packageBody() })) as SamsungInspectResult,
      );
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : "Package inspection failed");
    }
  }

  async function buildPlan() {
    setPlanError(null);
    setPlan(null);
    try {
      const result = (await runStep("plan", {
        action: "plan",
        ...packageBody(),
        ...(pitId ? { pit_artifact: pitId } : heimdall ? { heimdall } : {}),
        heimdall_version: heimdallVersion || undefined,
      })) as SamsungPlanResult;
      setPlan(result);
      if (result.plan_artifact?.id) setPlanId(result.plan_artifact.id);
      if (result.consent_sentence) setConsent(result.consent_sentence);
      await refresh();
    } catch (err) {
      setPlanError(err instanceof Error ? err.message : "Plan build failed");
    }
  }

  async function analyzeBudget() {
    setBudgetError(null);
    setBudget(null);
    try {
      setBudget(
        (await runStep("budget", {
          action: "budget",
          plan_artifact: planId,
          already_flashed: alreadyFlashed,
        })) as SamsungBudgetResult,
      );
    } catch (err) {
      setBudgetError(err instanceof Error ? err.message : "Transfer budget analysis failed");
    }
  }

  async function buildRescue() {
    setRescueError(null);
    setRescue(null);
    try {
      const body: Record<string, unknown> = {
        action: "rescue",
        ...packageBody(),
        ...(pitId ? { pit_artifact: pitId } : heimdall ? { heimdall } : {}),
        strategy: rescueStrategy,
      };
      if (rescueUserdataSize !== "") body.userdata_size = Number(rescueUserdataSize);
      if (rescueFactoryReset === "true") body.recovery_factory_reset = true;
      if (rescueFactoryReset === "false") body.recovery_factory_reset = false;
      const result = (await runStep("rescue", body)) as SamsungRescueResult;
      setRescue(result);
      if (result.plan_artifact?.id) setPlanId(result.plan_artifact.id);
      if (result.consent_sentence) setConsent(result.consent_sentence);
      await refresh();
    } catch (err) {
      setRescueError(err instanceof Error ? err.message : "Rescue planning failed");
    }
  }

  async function approvalAction(action: string) {
    setApprovalError(null);
    setApproval(null);
    try {
      const body: Record<string, unknown> = {
        action: "approval",
        approval_action: action,
      };
      if (action === "keygen") {
        const payload = (await runStep("approval", body)) as SamsungApprovalResult;
        setApproval(payload);
        if (payload.key_artifact?.id) setKeyId(payload.key_artifact.id);
        await refresh();
        return;
      }
      body.plan_artifact = planId;
      body.device_model = deviceModel;
      body.device_binary_floor = binaryFloor === "" ? undefined : Number(binaryFloor);
      body.consent = consent;
      if (action === "inspect") {
        body.key_artifact = keyId;
        body.token_artifact = tokenId;
      } else {
        body.key_artifact = keyId;
        if (action === "issue") {
          body.operator = operator;
          body.reason = reason;
        }
        if (action === "verify") body.token_artifact = tokenId;
      }
      const payload = (await runStep("approval", body)) as SamsungApprovalResult;
      setApproval(payload);
      if (action === "issue" && payload.token_artifact?.id) {
        setTokenId(payload.token_artifact.id);
      }
      await refresh();
    } catch (err) {
      setApprovalError(err instanceof Error ? err.message : "Samsung approval failed");
    }
  }

  async function runWipe() {
    setWipeError(null);
    setWipe(null);
    if (real && !policy?.enabled) {
      setWipeError("Real execution is disabled by local policy.");
      return;
    }
    if (real && confirmation.trim() !== (policy?.confirmation_phrase ?? "")) {
      setWipeError(`Type the exact confirmation phrase: ${policy?.confirmation_phrase ?? ""}`);
      return;
    }
    try {
      const body: Record<string, unknown> = {
        action: "wipe",
        plan_artifact: planId,
        ...(pitId ? { pit_artifact: pitId } : {}),
        ...(tokenId ? { token_artifact: tokenId } : {}),
        ...(keyId ? { key_artifact: keyId } : {}),
        ...(deviceModel ? { device_model: deviceModel } : {}),
        device_binary_floor: binaryFloor === "" ? undefined : Number(binaryFloor),
        consent,
        real,
        journal: undefined,
      };
      if (real) body.confirmation = confirmation;
      setWipe((await runStep("wipe", body)) as SamsungExecuteResult);
    } catch (err) {
      setWipeError(err instanceof Error ? err.message : "Samsung wipe failed");
    }
  }

  async function runExecute() {
    setExecuteError(null);
    setExecute(null);
    if (real && !policy?.enabled) {
      setExecuteError("Real execution is disabled by local policy.");
      return;
    }
    if (real && confirmation.trim() !== (policy?.confirmation_phrase ?? "")) {
      setExecuteError(`Type the exact confirmation phrase: ${policy?.confirmation_phrase ?? ""}`);
      return;
    }
    try {
      const body: Record<string, unknown> = {
        action: "execute",
        plan_artifact: planId,
        ...(pitId ? { pit_artifact: pitId } : {}),
        ...(tokenId ? { token_artifact: tokenId } : {}),
        ...(keyId ? { key_artifact: keyId } : {}),
        ...(deviceModel ? { device_model: deviceModel } : {}),
        device_binary_floor: binaryFloor === "" ? undefined : Number(binaryFloor),
        consent,
        real,
      };
      if (real) body.confirmation = confirmation;
      if (stopAfter !== "") body.stop_after = Number(stopAfter);
      setExecute((await runStep("execute", body)) as SamsungExecuteResult);
    } catch (err) {
      setExecuteError(err instanceof Error ? err.message : "Samsung execution failed");
    }
  }

  const hasPackage = Object.values(packageIds).some(Boolean);

  return (
    <div className="page">
      <PageHeader
        eyebrow="Samsung Download Mode · pinned Heimdall"
        title="Samsung Flash"
        description="Read the PIT, inspect a package, build a plan, issue a bound approval, and execute in the simulator or the gated real path. Every write is journaled and labelled with its verification level."
        actions={
          <Pill
            value={policy?.enabled ? "REAL ENABLED" : "SIMULATOR-ONLY"}
            tone={policy?.enabled ? "warn" : "info"}
          />
        }
      />

      <div className="callout callout-warn">
        <strong>Boundary: ADR-033/034 and KU-036.</strong>
        <span>
          The simulator is the default. Real Samsung writes require local policy enabled, the exact
          confirmation phrase, a verified approval token, a matching live PIT, and every safety rule
          at TRUE. The KU-032 external reviews remain open.
        </span>
      </div>

      <Card title="1 · Device PIT" subtitle="Read-only layout that anchors the plan" icon="terminal">
        <div className="form-grid form-grid-2">
          <ArtifactSelect
            label="PIT artifact"
            kind="samsung_pit"
            value={pitId}
            onChange={setPitId}
            artifacts={artifacts}
            hint="A saved heimdall print-pit dump"
          />
          <Field label="or heimdall path" hint="Read the live PIT (read-only)">
            <input
              className="input"
              value={heimdall}
              onChange={(event) => setHeimdall(event.target.value)}
              placeholder="heimdall.exe"
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button icon="search" loading={loading === "pit"} onClick={() => void readPit()}>
            Read PIT
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {pitError && <ErrorBox message={pitError} />}
        {pit && (
          <Card
            title="PIT layout"
            icon="terminal"
            actions={<Pill value={`${pit.entry_count ?? 0} partitions`} tone="info" />}
          >
            <KeyValue rows={[["Digest", <span className="mono">{pit.digest ?? "—"}</span>]]} />
          </Card>
        )}
      </div>

      <Card title="2 · Package" subtitle="Inspect the BL, AP, CP, and CSC tars" icon="catalog">
        <div className="form-grid form-grid-3">
          <ArtifactSelect label="BL artifact" kind="samsung_bl" value={packageIds.bl} onChange={(value) => setPackageIds((current) => ({ ...current, bl: value }))} artifacts={artifacts} />
          <ArtifactSelect label="AP artifact" kind="samsung_ap" value={packageIds.ap} onChange={(value) => setPackageIds((current) => ({ ...current, ap: value }))} artifacts={artifacts} />
          <ArtifactSelect label="CP artifact" kind="samsung_cp" value={packageIds.cp} onChange={(value) => setPackageIds((current) => ({ ...current, cp: value }))} artifacts={artifacts} />
          <ArtifactSelect label="CSC artifact" kind="samsung_csc" value={packageIds.csc} onChange={(value) => setPackageIds((current) => ({ ...current, csc: value }))} artifacts={artifacts} />
          <ArtifactSelect label="HOME_CSC artifact" kind="samsung_home_csc" value={packageIds.home_csc} onChange={(value) => setPackageIds((current) => ({ ...current, home_csc: value }))} artifacts={artifacts} />
        </div>
        <div className="form-actions">
          <Button
            variant="secondary"
            icon="search"
            loading={loading === "inspect"}
            disabled={!hasPackage}
            onClick={() => void inspectPackage()}
          >
            Inspect package
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {inspectError && <ErrorBox message={inspectError} />}
        {inspect && (
          <Card
            title="Package identity"
            icon="catalog"
            actions={<Pill value={inspect.wipe ? "WIPING CSC" : "HOME_CSC"} tone={inspect.wipe ? "warn" : "good"} />}
          >
            <KeyValue
              rows={[
                ["Model", inspect.model ?? "UNKNOWN"],
                ["PDA", inspect.pda_version ?? "UNKNOWN"],
                ["CSC", inspect.csc_version ?? "UNKNOWN"],
                ["Binary", inspect.binary_version === null || inspect.binary_version === undefined ? "UNKNOWN" : `U${inspect.binary_version}`],
                ["Files", String(inspect.files?.length ?? 0)],
              ]}
            />
          </Card>
        )}
      </div>

      <Card title="3 · Build plan" subtitle="Maps verified images to PIT partitions" icon="layers">
        <div className="form-grid form-grid-2">
          <Field label="Heimdall version" hint="Plan is pinned to this version">
            <input
              className="input mono"
              value={heimdallVersion}
              onChange={(event) => setHeimdallVersion(event.target.value)}
              placeholder="v2.1.0"
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button icon="play" loading={loading === "plan"} disabled={!hasPackage} onClick={() => void buildPlan()}>
            Build plan
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {planError && <ErrorBox message={planError} />}
        {plan && (
          <Card
            title="Samsung plan"
            icon="layers"
            actions={<Pill value={`${plan.entry_count ?? 0} entries`} tone="info" />}
          >
            <KeyValue
              rows={[
                ["Plan SHA-256", <span className="mono">{plan.plan_sha256 ?? "—"}</span>],
                ["PIT SHA-256", <span className="mono">{plan.pit_sha256 ?? "—"}</span>],
                ["Plan artifact", <span className="mono">{plan.plan_artifact?.id ?? "—"}</span>],
                ["Consent sentence", <span className="mono">{plan.consent_sentence ?? "not required"}</span>],
              ]}
            />
            <StepList
              steps={(plan.entries ?? []).map((entry) => {
                const route = plan.transfer_analysis?.entries.find(
                  (item) => item.partition === entry.partition,
                );
                return {
                  name: `${entry.partition} · ${entry.from_role}`,
                  state: route ? route.route.toUpperCase() : "PLANNED",
                  detail:
                    `${entry.size} bytes · ${entry.sha256.slice(0, 16)}… · ${entry.member_name}` +
                    (route ? ` · ${route.sequences} seq · ${route.reason}` : ""),
                };
              })}
            />
          </Card>
        )}
      </div>

      <Card
        title="3b · Transfer budget (HF-0003)"
        subtitle="Per-session cadence from the measured Loke transfer limit"
        icon="layers"
      >
        <div className="form-grid form-grid-2">
          <Field
            label="already flashed"
            hint="Comma-separated partitions written in prior sessions"
          >
            <input
              className="input mono"
              value={alreadyFlashed}
              onChange={(event) => setAlreadyFlashed(event.target.value)}
              placeholder="vbmeta,vbmeta_system,vendor_boot"
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button
            variant="secondary"
            icon="search"
            loading={loading === "budget"}
            disabled={!planId}
            onClick={() => void analyzeBudget()}
          >
            Analyze transfer budget
          </Button>
          <span className="muted">
            Read-only: partitions above the ~90 MiB session budget are routed, not retried.
          </span>
        </div>
        {budgetError && <ErrorBox message={budgetError} />}
        {budget && (
          <div className="result-area" aria-live="polite">
            <KeyValue
              rows={[
                ["Flashable", (budget.flashable ?? []).join(", ") || "none"],
                [
                  "Next session",
                  (budget.next_session?.flash_now ?? []).join(", ") || "nothing flashable remains",
                ],
                [
                  "Next --already-flashed",
                  <span className="mono">
                    {(budget.next_session?.next_already_flashed ?? []).join(",") || "—"}
                  </span>,
                ],
                [
                  "Not via Heimdall",
                  (budget.unflashable ?? [])
                    .map((item) => `${item.partition} → ${item.route}`)
                    .join(", ") || "none",
                ],
              ]}
            />
            <StepList
              steps={(budget.entries ?? []).map((entry) => ({
                name: `${entry.partition} · ${entry.size} bytes`,
                state: entry.route.toUpperCase(),
                detail: `${entry.sequences} sequences · ${entry.reason} (${entry.citations.join(", ")})`,
              }))}
            />
          </div>
        )}
      </Card>

      <Card title="Rescue · when factory reset is missing or blocked" subtitle="Cited stock-recovery reflash, sparse userdata, or official stop path" icon="recovery">
        <p className="muted">
          The HF-0006 erase command is never retried. Cairn evaluates legal routes and can build a
          one-partition stock-recovery plan or a tiny sparse userdata plan. Real execution still
          uses the normal approval, policy, PIT, safety, and consent gates.
        </p>
        <div className="form-grid form-grid-3">
          <Field label="strategy" hint="auto picks the best cited buildable route">
            <select className="input" value={rescueStrategy} onChange={(event) => setRescueStrategy(event.target.value)}>
              <option value="auto">auto</option>
              <option value="recovery-wipe">recovery-wipe</option>
              <option value="recovery-reflash">recovery-reflash</option>
              <option value="sparse-userdata">sparse-userdata</option>
              <option value="fastboot-unlocked">fastboot-unlocked</option>
              <option value="odin-style-userdata">odin-style-userdata</option>
              <option value="official-service">official-service</option>
            </select>
          </Field>
          <Field label="recovery menu">
            <select className="input" value={rescueFactoryReset} onChange={(event) => setRescueFactoryReset(event.target.value)}>
              <option value="unknown">unknown</option>
              <option value="true">has factory reset</option>
              <option value="false">no factory reset option</option>
            </select>
          </Field>
          <Field label="userdata size (bytes)" hint="Required for sparse-userdata when PIT reports dynamic userdata">
            <input className="input mono" type="number" min={4096} value={rescueUserdataSize} onChange={(event) => setRescueUserdataSize(event.target.value)} placeholder="17179869184" />
          </Field>
        </div>
        <div className="form-actions">
          <Button
            variant="secondary"
            icon="search"
            loading={loading === "rescue"}
            disabled={!hasPackage}
            onClick={() => void buildRescue()}
          >
            Evaluate rescue routes
          </Button>
          <span className="muted">No device access; this only evaluates and builds a plan.</span>
        </div>
        {rescueError && <ErrorBox message={rescueError} />}
        {rescue && (
          <div className="result-area" aria-live="polite">
            <KeyValue
              rows={[
                ["Recommended", rescue.recommended ?? "none"],
                ["Selected", rescue.selected_strategy ?? "none"],
                ["Plan", rescue.plan_sha256 ? <span className="mono">{rescue.plan_sha256}</span> : "no host plan"],
                ["Wipe", rescue.wipe === undefined ? "—" : String(rescue.wipe)],
                ["Sparse expanded", rescue.sparse_image ? `${rescue.sparse_image.expanded_size} bytes` : "—"],
              ]}
            />
            <StepList
              steps={(rescue.candidates ?? []).map((candidate) => ({
                name: `${candidate.strategy} · ${candidate.title}`,
                state: candidate.state,
                detail: `${candidate.reasons.join(" ")} (${candidate.citations.join(", ")})`,
              }))}
            />
            {rescue.consent_sentence && <p className="muted mono">Consent: {rescue.consent_sentence}</p>}
            {(rescue.notes ?? []).map((note) => <p className="muted" key={note}>{note}</p>)}
            {(rescue.outcome_notes ?? []).map((note) => <p className="muted" key={note}>{note}</p>)}
          </div>
        )}
      </Card>

      <Card title="4 · Approval (KU-036)" subtitle="Issue and verify the bound HMAC token" icon="shield">
        <div className="form-grid form-grid-3">
          <ArtifactSelect label="plan artifact" kind="samsung_plan" value={planId} onChange={setPlanId} artifacts={artifacts} optional={false} />
          <ArtifactSelect label="approval key artifact" kind="approval_key" value={keyId} onChange={setKeyId} artifacts={artifacts} />
          <ArtifactSelect label="approval token artifact" kind="samsung_approval_token" value={tokenId} onChange={setTokenId} artifacts={artifacts} />
          <Field label="device model" hint="As shown in Download Mode">
            <input className="input mono" value={deviceModel} onChange={(event) => setDeviceModel(event.target.value)} placeholder="SM-A065F" />
          </Field>
          <Field label="device binary floor" hint="Knox binary floor read from the device">
            <input className="input" type="number" min={0} value={binaryFloor} onChange={(event) => setBinaryFloor(event.target.value)} placeholder="5" />
          </Field>
          <Field label="wipe consent" hint="Exact sentence for a wiping CSC plan">
            <input className="input" value={consent} onChange={(event) => setConsent(event.target.value)} />
          </Field>
          <Field label="operator">
            <input className="input" value={operator} onChange={(event) => setOperator(event.target.value)} placeholder="technician" />
          </Field>
          <Field label="reason">
            <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} placeholder="why this write is approved" />
          </Field>
        </div>
        <div className="form-actions">
          <Button variant="secondary" icon="play" loading={loading === "approval"} onClick={() => void approvalAction("keygen")}>
            Generate key
          </Button>
          <Button variant="secondary" icon="play" loading={loading === "approval"} onClick={() => void approvalAction("issue")}>
            Issue token
          </Button>
          <Button variant="secondary" icon="shield" loading={loading === "approval"} onClick={() => void approvalAction("verify")}>
            Verify token
          </Button>
          <Button variant="ghost" icon="search" loading={loading === "approval"} onClick={() => void approvalAction("inspect")}>
            Inspect token
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {approvalError && <ErrorBox message={approvalError} />}
        {approval && (
          <Card
            title="Samsung approval"
            icon="shield"
            actions={approval.state ? <Pill value={approval.state} /> : undefined}
          >
            <CodeBlock value={approval} maxHeight={280} />
          </Card>
        )}
      </div>

      <Card title="5 · Execute" subtitle="Simulator by default; real path only under local policy" icon="execute">
        <div className="form-section">
          <div className="form-section-title">Write gate</div>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={real}
              disabled={!policy?.enabled}
              onChange={(event) => setReal(event.target.checked)}
            />
            <span>
              Real device write {policy?.enabled ? "— enabled by local operator policy" : "— disabled by local policy"}
            </span>
          </label>
          {real && (
            <div className="form-grid form-grid-2">
              <Field label="confirmation phrase" required hint="Type the exact phrase to pass the local gate">
                <input className="input mono" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} placeholder={policy?.confirmation_phrase ?? ""} />
              </Field>
              <Field label="stop after partitions" hint="Optional operator cap; journal remains resumable">
                <input className="input" type="number" min={1} value={stopAfter} onChange={(event) => setStopAfter(event.target.value)} />
              </Field>
            </div>
          )}
        </div>
        <div className="form-actions">
          <Button
            icon="play"
            loading={loading === "execute"}
            disabled={!planId || (real && !policy?.enabled)}
            onClick={() => void runExecute()}
          >
            {real ? "Execute for real" : "Execute in simulator"}
          </Button>
          <span className="muted">
            {real ? "Real writes need token, key, PIT, and safety at TRUE." : "No device access; every write is SIMULATED."}
          </span>
        </div>
      </Card>

      <Card title="6 · Factory reset (remove forgotten lock screen)" subtitle="Odin 0x64/0x07 erase userdata; not an FRP bypass" icon="recovery">
        <p className="muted">
          Erases userdata in place, clearing a forgotten screen lock. Requires the same gates as
          execute plus the exact consent sentence. Does not bypass FRP.
        </p>
        <div className="form-actions">
          <Button
            icon="play"
            loading={loading === "wipe"}
            disabled={!planId || (real && !policy?.enabled)}
            onClick={() => void runWipe()}
          >
            {real ? "Wipe for real" : "Rehearse wipe in simulator"}
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {wipeError && <ErrorBox message={wipeError} />}
        {wipe && (
          <Card title="Wipe result" icon="recovery">
            <KeyValue
              rows={[
                ["Mode", wipe.mode ?? "—"],
                ["Verification", wipe.verification_level ?? "—"],
                ["OK", String(wipe.ok ?? false)],
                ["Journal", <span className="mono">{wipe.journal_path ?? "—"}</span>],
                ["Duration", `${wipe.duration_s ?? 0} s`],
              ]}
            />
          </Card>
        )}
      </div>

      <div className="result-area" aria-live="polite">
        {executeError && <ErrorBox message={executeError} />}
        {execute && (
          <Card
            title="Samsung execution result"
            icon="execute"
            actions={
              <>
                <Pill value={execute.verification_level ?? "UNKNOWN"} tone={execute.simulated ? "info" : "warn"} />
                <Pill value={execute.mode === "real" ? "REAL" : "SIMULATED"} tone={execute.simulated ? "info" : "warn"} />
                <Pill value={execute.ok ? "TRUE" : "FALSE"} tone={execute.ok ? "good" : "bad"} />
              </>
            }
          >
            {execute.error && <ErrorBox message={execute.error} />}
            <KeyValue
              rows={[
                ["Flashed", (execute.flashed ?? []).join(", ") || "none"],
                ["Journal", <span className="mono">{execute.journal_path ?? "—"}</span>],
                ["Duration", `${execute.duration_s ?? 0} s`],
              ]}
            />
            {execute.output && <CodeBlock value={execute.output} maxHeight={240} />}
            {!execute.ok && !execute.error && (
              <EmptyState icon="alert" title="Plan did not complete" text="Review the journal and output before retrying." />
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
