import { useEffect, useState } from "react";
import { apiPost } from "../api";
import { Card, KeyValue, PageHeader, Pill } from "../components";
import { usePolicy } from "../hooks";
import type { StatePayload } from "../types";

export function AboutPage() {
  const { policy, error: policyError } = usePolicy();
  const [state, setState] = useState<StatePayload | null>(null);
  const [error, setError] = useState<string | null>(null);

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
                "Loopback only",
                "Yes. No telemetry. Works without cloud. The optional AI advisor sends scrubbed facts to the endpoint you configure and is advisory only.",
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

      <Card title="Safety boundary" subtitle="Stated by the service" icon="shield">
        <p>{state?.boundary ?? "—"}</p>
      </Card>
    </div>
  );
}
