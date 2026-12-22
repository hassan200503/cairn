import { useState } from "react";
import { apiPost } from "../api";
import { Button, Card, ErrorBox, Field, PageHeader, Pill, StepList } from "../components";
import type { DoctorResult } from "../types";

export function DoctorPage() {
  const [fastboot, setFastboot] = useState("");
  const [serial, setSerial] = useState("");
  const [soak, setSoak] = useState("3");
  const [simulate, setSimulate] = useState("");
  const [result, setResult] = useState<DoctorResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<DoctorResult>("doctor", {
        fastboot: fastboot || null,
        serial: serial || null,
        soak: Number(soak) || 0,
        simulate: simulate || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Host Doctor failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Read-only host checks"
        title="Host Doctor"
        description="Check the local fastboot toolchain, USB link stability, and host readiness before touching a device. Nothing here writes."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Host checks" subtitle="Provide a fastboot path or replay a transcript" icon="doctor">
          <div className="form-grid">
            <Field label="fastboot path" hint="Leave empty to auto-detect">
              <input
                className="input"
                value={fastboot}
                onChange={(event) => setFastboot(event.target.value)}
                placeholder="auto-detect"
              />
            </Field>
            <Field label="serial" hint="Optional device serial filter">
              <input
                className="input"
                value={serial}
                onChange={(event) => setSerial(event.target.value)}
                placeholder="optional"
              />
            </Field>
            <Field label="link soak attempts" hint="0 skips the soak">
              <input
                className="input"
                type="number"
                min={0}
                value={soak}
                onChange={(event) => setSoak(event.target.value)}
              />
            </Field>
            <Field label="simulate transcript" hint="Replay a scrubbed fastboot transcript">
              <input
                className="input"
                value={simulate}
                onChange={(event) => setSimulate(event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="play" loading={loading} onClick={() => void run()}>
              Run host checks
            </Button>
            <span className="muted">No writes. No device mutation.</span>
          </div>
        </Card>

        <Card title="What is checked" subtitle="Evidence over assumptions" icon="shield">
          <ul className="check-list">
            <li>Fastboot binary identity, version, and pinned manifest verification.</li>
            <li>USB transport presence and link soak stability across repeated probes.</li>
            <li>Host prerequisites the executor relies on before a write is allowed.</li>
            <li>Every result is reported as TRUE, FALSE, or UNKNOWN with a source.</li>
          </ul>
          <div className="callout">
            <strong>UNKNOWN blocks.</strong>
            <span>A missing tool or unstable link is not a warning to ignore.</span>
          </div>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Host verdict"
            subtitle={result.simulated ? "Transcript simulator replay" : "Live host inspection"}
            icon="doctor"
            actions={
              <>
                {result.simulated && <Pill value="SIMULATED" />}
                <Pill value={result.verdict ?? "UNKNOWN"} />
              </>
            }
          >
            <StepList
              steps={(result.checks ?? []).map((check) => ({
                name: check.name,
                state: check.state,
                detail: check.detail,
              }))}
            />
            {result.soak && (
              <div className="soak-strip">
                <div>
                  <span>Attempts</span>
                  <strong>{result.soak.attempts}</strong>
                </div>
                <div>
                  <span>Failures</span>
                  <strong>{result.soak.failures}</strong>
                </div>
                <div>
                  <span>Max latency</span>
                  <strong>{result.soak.max_ms} ms</strong>
                </div>
              </div>
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
