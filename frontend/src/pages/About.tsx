import { useEffect, useState } from "react";
import { apiPost } from "../api";
import { Button, Card, ErrorBox, Field, KeyValue, PageHeader, Pill } from "../components";
import { usePolicy } from "../hooks";
import type { ExplainEntryResult, ExplainResult, StatePayload } from "../types";

export function AboutPage() {
  const { policy, error: policyError } = usePolicy();
  const [state, setState] = useState<StatePayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [entryId, setEntryId] = useState("");
  const [explained, setExplained] = useState<ExplainEntryResult | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [explainLoading, setExplainLoading] = useState(false);

  async function explain() {
    setExplainError(null);
    setExplained(null);
    if (!entryId.trim()) {
      setExplainError("Type a rule, finding, or level ID, for example SR-004, HF-0003, or V1.");
      return;
    }
    setExplainLoading(true);
    try {
      const payload = await apiPost<ExplainResult>("explain", {
        action: "get",
        entry: entryId.trim(),
      });
      setExplained(payload.entry ?? null);
    } catch (err) {
      setExplainError(err instanceof Error ? err.message : "Lookup failed");
    } finally {
      setExplainLoading(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    void apiPost<StatePayload>("state")
      .then((payload) => {
        if (!cancelled) setState(payload);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "State unavailable");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="page">
      <PageHeader
        eyebrow="Local workbench"
        title="About Cairn"
        description="Cairn refuses unsafe jobs before writing, verifies every write at a stated level, journals every step, and checks recovery before taking risk."
        actions={<Pill value={state?.version ? `v${state.version}` : "UNKNOWN"} tone="info" />}
      />

      {error && <p className="muted">{error}</p>}
      {policyError && <p className="muted">{policyError}</p>}

      <div className="form-grid form-grid-2">
        <Card title="Build" subtitle="Running process" icon="info">
          <KeyValue
            rows={[
              ["Version", state?.version ?? "—"],
              ["Platform", state?.platform ?? "—"],
              ["Python", state?.python ?? "—"],
              [
                "Desktop workbench",
                "PC/laptop only. Loopback only, no telemetry, and works without cloud. The optional AI advisor and AI Flash agent send only configured data to the endpoint you choose.",
              ],
            ]}
          />
        </Card>

        <Card
          title="Real-execution policy"
          subtitle="Local operator choice; off by default"
          icon="lock"
          actions={
            <Pill
              value={policy?.enabled ? "REAL ENABLED" : "SIMULATOR-ONLY"}
              tone={policy?.enabled ? "warn" : "info"}
            />
          }
        >
          <KeyValue
            rows={[
              ["Enabled", policy?.enabled ? "Yes (operator risk decision)" : "No"],
              ["Environment variable", <span className="mono">{policy?.env_var ?? "—"}</span>],
              [
                "Confirmation phrase",
                <span className="mono">{policy?.confirmation_phrase ?? "—"}</span>,
              ],
              ["Additional gate", policy?.gate ?? "—"],
            ]}
          />
          {policy?.support_note && <p className="muted">{policy.support_note}</p>}
        </Card>
      </div>

      <Card title="Verification levels" subtitle="No write is labelled verified without a level" icon="shield">
        <KeyValue
          rows={Object.entries(state?.levels ?? {}).map(([level, label]) => [
            level,
            label as string,
          ])}
        />
      </Card>

      <Card
        title="AI flash flow"
        subtitle="Simulation first, learning on every attempt, then the gated real phase"
        icon="flash"
      >
        <ul className="check-list">
          <li>The model runs a simulated flash end to end first; a failed attempt returns as evidence for a reasoned retry.</li>
          <li>Each attempt updates real neural network weights. Promotion still needs held-out real samples above the baseline.</li>
          <li>After simulation succeeds, the real phase still needs local policy, the exact confirmation phrase, a READY/CLEARED session, a TRUE verdict, and an approval token.</li>
          <li>The model is advisory and never sets a verdict. Screen-lock removal is never a bypass: FRP, account checks, and lock screens are never circumvented; the Samsung factory reset is a separate explicit operator action.</li>
        </ul>
      </Card>

      <Card
        title="Check explainer"
        subtitle="Plain language for every rule, finding, and level (offline, read-only)"
        icon="search"
      >
        <div className="form-grid form-grid-2">
          <Field label="check ID" hint="SR-001…SR-023, HF-0001…HF-0006, V0…V3">
            <input
              className="input mono"
              value={entryId}
              onChange={(event) => setEntryId(event.target.value)}
              placeholder="SR-004"
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button icon="search" loading={explainLoading} onClick={() => void explain()}>
            Explain check
          </Button>
          <span className="muted">Static, source-cited text. It never changes a verdict.</span>
        </div>
        {explainError && <ErrorBox message={explainError} />}
        {explained && (
          <div className="result-area" aria-live="polite">
            <KeyValue
              rows={[
                ["ID", <span className="mono">{explained.id}</span>],
                ["Kind", explained.kind ?? "—"],
                ["Title", explained.title ?? "—"],
                ["Plain meaning", explained.plain ?? "—"],
                ["Blocks", explained.blocks ?? "—"],
                ["Next action", explained.next_action ?? "—"],
                ["Override", explained.override ?? "—"],
                ["Sources", <span className="mono">{(explained.sources ?? []).join(", ")}</span>],
              ]}
            />
          </div>
        )}
      </Card>

      <Card title="Safety boundary" subtitle="Stated by the service" icon="shield">
        <p>{state?.boundary ?? "—"}</p>
      </Card>
    </div>
  );
}
