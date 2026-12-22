import { useState } from "react";
import { apiPost } from "../api";
import { Button, Card, ErrorBox, Field, PageHeader, Pill, safeText } from "../components";
import type { ProbeResult } from "../types";

export function DevicePage() {
  const [fastboot, setFastboot] = useState("");
  const [serial, setSerial] = useState("");
  const [simulate, setSimulate] = useState("");
  const [result, setResult] = useState<ProbeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<ProbeResult>("probe", {
        fastboot: fastboot || null,
        serial: serial || null,
        simulate: simulate || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Device probe failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Read-only getvar"
        title="Device Probe"
        description="Collect device variables and a fingerprint from a live device or a scrubbed transcript. The probe never writes and never returns the raw serial."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Probe target" subtitle="Live fastboot or transcript replay" icon="device">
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
            <Field
              label="simulate transcript"
              hint="Replay a recorded getvar session instead of touching hardware"
              className="field-span"
            >
              <input
                className="input"
                value={simulate}
                onChange={(event) => setSimulate(event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="search" loading={loading} onClick={() => void run()}>
              Probe device
            </Button>
            <span className="muted">getvar only. No flash, erase, or reboot.</span>
          </div>
        </Card>

        <Card title="Evidence contract" subtitle="What a probe result means" icon="shield">
          <ul className="check-list">
            <li>Each variable becomes an evidence fact with a state and source.</li>
            <li>Missing variables are UNKNOWN and block downstream gates.</li>
            <li>The raw serial is never echoed; only its presence is reported.</li>
            <li>Transcript replay is labelled SIMULATED and is not device evidence.</li>
          </ul>
          <div className="callout">
            <strong>Device identity anchors the plan.</strong>
            <span>Fingerprint, product, and build evidence bind approval and recovery.</span>
          </div>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Probe evidence"
            subtitle={
              result.detail ||
              `${result.facts?.length ?? 0} variables collected${result.serial_present ? " · serial present" : ""}`
            }
            icon="device"
            actions={
              <>
                {result.simulated && <Pill value="SIMULATED" />}
                <Pill value={result.tool_ok ? "TRUE" : "FALSE"} />
              </>
            }
          >
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Variable</th>
                    <th>State</th>
                    <th>Value</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {(result.facts ?? []).map((fact) => (
                    <tr key={fact.name}>
                      <td className="mono">{fact.name}</td>
                      <td>
                        <Pill value={fact.state} />
                      </td>
                      <td>{safeText(fact.value)}</td>
                      <td className="muted">
                        {fact.detail}
                        <span className="source-tag">{fact.source}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {(!result.facts || result.facts.length === 0) && (
              <p className="muted">The probe returned no variables.</p>
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
