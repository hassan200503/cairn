import { useState } from "react";
import { apiPost } from "../api";
import {
  ArtifactSelect,
  Button,
  Card,
  ErrorBox,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  StepList,
} from "../components";
import { useArtifacts, usePolicy } from "../hooks";
import type { ExecuteResult } from "../types";

function stepState(state: string | undefined): string {
  if (state === "done") return "TRUE";
  if (state === "aborted") return "FALSE";
  return "UNKNOWN";
}

export function ExecutePage() {
  const { artifacts } = useArtifacts();
  const { policy } = usePolicy();
  const [stateId, setStateId] = useState("");
  const [tokenId, setTokenId] = useState("");
  const [keyId, setKeyId] = useState("");
  const [simulateId, setSimulateId] = useState("");
  const [nonce, setNonce] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [stagingDir, setStagingDir] = useState("");
  const [journal, setJournal] = useState("");
  const [timeout, setTimeoutValue] = useState("600");
  const [real, setReal] = useState(false);
  const [confirmation, setConfirmation] = useState("");
  const [result, setResult] = useState<ExecuteResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setError(null);
    setResult(null);
    if (real && !policy?.enabled) {
      setError("Real-device execution is disabled by local policy.");
      return;
    }
    if (real && confirmation.trim() !== (policy?.confirmation_phrase ?? "")) {
      setError(`Type the exact confirmation phrase: ${policy?.confirmation_phrase ?? ""}`);
      return;
    }
    if (!real && !simulateId) {
      setError("Choose a simulator transcript artifact.");
      return;
    }
    setLoading(true);
    try {
      const body: Record<string, unknown> = {
        state_artifact: stateId,
        token_artifact: tokenId,
        key_artifact: keyId,
        nonce: nonce || null,
        device_fingerprint: fingerprint || null,
        staging_dir: stagingDir || null,
        journal: journal || null,
        timeout_s: Number(timeout) || 600,
      };
      if (real) {
        body.real = true;
        body.confirmation = confirmation;
      } else {
        body.simulate_artifact = simulateId;
      }
      const payload = await apiPost<ExecuteResult>("execute", body);
      if (payload.executed === false) {
        setError(`approval: ${JSON.stringify(payload.approval ?? payload)}`);
        return;
      }
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Execution failed");
    } finally {
      setLoading(false);
    }
  }

  const steps = result?.steps ?? result?.writes ?? [];
  const resultMode = result?.simulated ? "SIMULATED" : "REAL";
  const realEnabled = policy?.enabled === true;

  return (
    <div className="page">
      <PageHeader
        eyebrow={realEnabled ? "Local policy: real execution enabled" : "Transcript simulator only"}
        title="Execute (SIM)"
        description="Execute an approved plan. Every write is journaled, hash-chained, and labelled with its verification level. The simulator is the default; the real path opens only when the local operator enables policy and types the exact confirmation phrase."
        actions={<Pill value={realEnabled ? "REAL ENABLED" : "SIMULATOR-ONLY"} tone={realEnabled ? "warn" : "info"} />}
      />

      <div className="callout callout-warn">
        <strong>Boundary: ADR-027 / ADR-032.</strong>
        <span>
          Real-device execution is off unless CAIRN_ENABLE_REAL_EXECUTION=1 or cairn ui starts with
          --enable-real-execution. Even then it needs a READY/CLEARED session, a TRUE safety verdict,
          a verified approval token, and the exact confirmation phrase. The KU-032 external reviews
          remain open.
        </span>
      </div>

      <Card
        title="Approved plan inputs"
        subtitle="Session state, approval token, and transcript artifacts"
        icon="execute"
      >
        <div className="form-section">
          <div className="form-section-title">Required</div>
          <div className="form-grid form-grid-2">
            <ArtifactSelect
              label="wizard session artifact"
              kind="session"
              value={stateId}
              onChange={setStateId}
              artifacts={artifacts}
              optional={false}
              hint="Upload the session JSON or use the one the wizard stored"
            />
            <ArtifactSelect
              label="simulate transcript artifact"
              kind="transcript"
              value={simulateId}
              onChange={setSimulateId}
              artifacts={artifacts}
              hint="Required in simulator mode"
            />
            <ArtifactSelect
              label="approval token artifact"
              kind="approval_token"
              value={tokenId}
              onChange={setTokenId}
              artifacts={artifacts}
              optional={false}
            />
            <ArtifactSelect
              label="approval key artifact"
              kind="approval_key"
              value={keyId}
              onChange={setKeyId}
              artifacts={artifacts}
              optional={false}
            />
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Binding & staging</div>
          <div className="form-grid form-grid-3">
            <Field label="nonce" hint="If the session has no probed binding">
              <input
                className="input mono"
                value={nonce}
                onChange={(event) => setNonce(event.target.value)}
                placeholder="32 hex chars"
              />
            </Field>
            <Field label="device fingerprint" hint="Must match the approval binding">
              <input
                className="input mono"
                value={fingerprint}
                onChange={(event) => setFingerprint(event.target.value)}
                placeholder="hex64"
              />
            </Field>
            <Field label="staging dir" hint="Must match the transcript's staged paths">
              <input
                className="input"
                value={stagingDir}
                onChange={(event) => setStagingDir(event.target.value)}
                placeholder="staging"
              />
            </Field>
            <Field label="journal path" hint="Optional write-ahead journal destination">
              <input
                className="input"
                value={journal}
                onChange={(event) => setJournal(event.target.value)}
                placeholder="journal.jsonl"
              />
            </Field>
            <Field label="timeout seconds">
              <input
                className="input"
                type="number"
                min={1}
                value={timeout}
                onChange={(event) => setTimeoutValue(event.target.value)}
              />
            </Field>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Write gate</div>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={real}
              disabled={!realEnabled}
              onChange={(event) => setReal(event.target.checked)}
            />
            <span>
              Real device write {realEnabled ? "— enabled by local operator policy" : "— disabled by local policy"}
            </span>
          </label>
          {real && (
            <Field label="confirmation phrase" required hint="Type the exact phrase to pass the local gate">
              <input
                className="input mono"
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
                placeholder={policy?.confirmation_phrase ?? ""}
              />
            </Field>
          )}
        </div>

        <div className="form-actions">
          <Button icon="play" loading={loading} disabled={real && !realEnabled} onClick={() => void run()}>
            {real ? "Execute on device" : "Execute in simulator"}
          </Button>
          <span className="muted">
            {real ? "The operator accepts the KU-032-open risk." : "No device access; every write is SIMULATED."}
          </span>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Execution result"
            subtitle="Journaled, hash-chained writes"
            icon="execute"
            actions={
              <>
                <Pill value={resultMode} tone={result.simulated ? "info" : "warn"} />
                <Pill value={result.verdict ?? "UNKNOWN"} />
              </>
            }
          >
            <StepList
              steps={steps.map((step) => ({
                name: `#${step.number} ${step.action}${step.partition ? ` ${step.partition}` : ""}`,
                state: stepState(step.state),
                detail: step.detail || step.reason || "",
              }))}
            />
            {steps.length === 0 && <p className="muted">Completed with no write steps reported.</p>}
            <div className={`verdict-banner verdict-${(result.verdict ?? "unknown").toLowerCase()}`}>
              <span className="verdict-label">Execution verdict</span>
              <strong>{result.verdict ?? "UNKNOWN"}</strong>
              <p>
                {result.verdict === "TRUE"
                  ? result.simulated
                    ? "The simulator completed every step at the stated verification level (SIMULATED)."
                    : "The device writes completed at the stated verification level (V0)."
                  : "The execution did not complete cleanly. Review the journal before retrying."}
              </p>
            </div>
            {result.journal_path && (
              <KeyValue rows={[["Journal", <span className="mono">{result.journal_path}</span>]]} />
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
