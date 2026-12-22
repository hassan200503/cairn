import { useState } from "react";
import { apiPost } from "../api";
import {
  Button,
  Card,
  ErrorBox,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  StepList,
} from "../components";
import type { ExecuteResult } from "../types";

function stepState(state: string | undefined): string {
  if (state === "done") return "TRUE";
  if (state === "aborted") return "FALSE";
  return "UNKNOWN";
}

export function ExecutePage() {
  const [statePath, setStatePath] = useState("");
  const [token, setToken] = useState("");
  const [key, setKey] = useState("");
  const [simulate, setSimulate] = useState("");
  const [nonce, setNonce] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [stagingDir, setStagingDir] = useState("");
  const [journal, setJournal] = useState("");
  const [timeout, setTimeoutValue] = useState("600");
  const [result, setResult] = useState<ExecuteResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<ExecuteResult>("execute", {
        state: statePath,
        token,
        key,
        simulate,
        nonce: nonce || null,
        device_fingerprint: fingerprint || null,
        staging_dir: stagingDir || null,
        journal: journal || null,
        timeout_s: Number(timeout) || 600,
      });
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

  return (
    <div className="page">
      <PageHeader
        eyebrow="Transcript simulator only"
        title="Execute (SIM)"
        description="Execute an approved plan against the transcript simulator. Every write is journaled, hash-chained, and labelled SIMULATED. A real fastboot binary is refused here by construction."
        actions={<Pill value="SIMULATED" />}
      />

      <div className="callout callout-warn">
        <strong>Boundary: ADR-027.</strong>
        <span>
          This dashboard cannot flash a real device. Real fastboot and Samsung Heimdall paths live
          behind the CLI gate stack and are never exposed through this API.
        </span>
      </div>

      <Card
        title="Approved plan inputs"
        subtitle="Session state, approval token, and transcript"
        icon="execute"
      >
        <div className="form-section">
          <div className="form-section-title">Required</div>
          <div className="form-grid form-grid-2">
            <Field label="wizard session state" required>
              <input
                className="input"
                value={statePath}
                onChange={(event) => setStatePath(event.target.value)}
                placeholder="session.json"
              />
            </Field>
            <Field label="simulate transcript" required>
              <input
                className="input"
                value={simulate}
                onChange={(event) => setSimulate(event.target.value)}
                placeholder="transcripts/writes.json"
              />
            </Field>
            <Field label="approval token" required>
              <input
                className="input"
                value={token}
                onChange={(event) => setToken(event.target.value)}
                placeholder="token.json"
              />
            </Field>
            <Field label="approval key" required>
              <input
                className="input"
                value={key}
                onChange={(event) => setKey(event.target.value)}
                placeholder="approval.key"
              />
            </Field>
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

        <div className="form-actions">
          <Button icon="play" loading={loading} onClick={() => void run()}>
            Execute in simulator
          </Button>
          <span className="muted">No real transport is reachable from this surface.</span>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Execution result"
            subtitle="Journaled, hash-chained simulator writes"
            icon="execute"
            actions={
              <>
                <Pill value="SIMULATED" />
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
                  ? "The simulator completed every step at the stated verification level."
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
