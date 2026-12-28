import { useState } from "react";
import { apiPost } from "../api";
import {
  ArtifactSelect,
  Button,
  Card,
  EmptyState,
  ErrorBox,
  Field,
  PageHeader,
  Pill,
} from "../components";
import { useArtifacts, usePolicy } from "../hooks";
import type { DeviceListResult } from "../types";

interface SamsungDetect {
  simulated?: boolean;
  version?: string;
  detected?: boolean;
  state?: string;
  error?: string;
}

export function DevicesPage() {
  const { artifacts } = useArtifacts();
  const { policy } = usePolicy();
  const [transcriptId, setTranscriptId] = useState("");
  const [fastbootPath, setFastbootPath] = useState("");
  const [listing, setListing] = useState<DeviceListResult | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [listLoading, setListLoading] = useState(false);

  const [heimdallPath, setHeimdallPath] = useState("");
  const [simulatedDetect, setSimulatedDetect] = useState(true);
  const [detect, setDetect] = useState<SamsungDetect | null>(null);
  const [detectError, setDetectError] = useState<string | null>(null);
  const [detectLoading, setDetectLoading] = useState(false);

  async function listDevices() {
    setListLoading(true);
    setListError(null);
    setListing(null);
    try {
      const body: Record<string, unknown> = {};
      if (transcriptId) body.transcript_artifact = transcriptId;
      else if (fastbootPath) body.fastboot = fastbootPath;
      else {
        setListError("Choose a transcript artifact or supply a fastboot path.");
        return;
      }
      setListing(await apiPost<DeviceListResult>("devices", body));
    } catch (err) {
      setListError(err instanceof Error ? err.message : "Device listing failed");
    } finally {
      setListLoading(false);
    }
  }

  async function detectSamsung() {
    setDetectLoading(true);
    setDetectError(null);
    setDetect(null);
    try {
      const body: Record<string, unknown> = { action: "detect" };
      if (simulatedDetect) body.simulated = true;
      else if (heimdallPath) body.heimdall = heimdallPath;
      else {
        setDetectError("Supply a Heimdall path or use the simulated detection.");
        return;
      }
      setDetect(await apiPost<SamsungDetect>("samsung", body));
    } catch (err) {
      setDetectError(err instanceof Error ? err.message : "Detection failed");
    } finally {
      setDetectLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Read-only discovery"
        title="Devices"
        description="List fastboot devices and detect a Samsung device in Download Mode. Raw serials are never returned; only opaque IDs and serial hashes leave the service."
        actions={
          <Pill
            value={policy?.enabled ? "REAL ENABLED" : "SIMULATOR-ONLY"}
            tone={policy?.enabled ? "warn" : "info"}
          />
        }
      />

      <Card title="Fastboot devices" subtitle="Read-only fastboot devices probe" icon="device">
        <div className="form-grid form-grid-2">
          <ArtifactSelect
            label="transcript artifact"
            kind="transcript"
            value={transcriptId}
            onChange={setTranscriptId}
            artifacts={artifacts}
            hint="Replay a scrubbed transcript instead of touching hardware"
          />
          <Field label="fastboot path" hint="Read-only probe on a real binary when no transcript is chosen">
            <input
              className="input"
              value={fastbootPath}
              onChange={(event) => setFastbootPath(event.target.value)}
              placeholder="auto-detect is available through the CLI"
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button icon="refresh" loading={listLoading} onClick={() => void listDevices()}>
            List fastboot devices
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {listError && <ErrorBox message={listError} />}
        {listing && (
          <Card
            title="Fastboot device list"
            subtitle={listing.simulated ? "Replayed from a transcript" : "Read from fastboot"}
            icon="device"
            actions={<Pill value={listing.simulated ? "SIMULATED" : "LIVE READ"} tone={listing.simulated ? "info" : "warn"} />}
          >
            {!listing.ok && <ErrorBox message={listing.detail || "fastboot devices failed"} />}
            {(listing.devices ?? []).length === 0 ? (
              <EmptyState icon="device" title="No devices reported" text="No fastboot device matched this probe." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Opaque ID</th>
                      <th>Transport</th>
                      <th>State</th>
                      <th>Serial SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(listing.devices ?? []).map((device) => (
                      <tr key={device.id}>
                        <td className="mono">{device.id}</td>
                        <td>{device.transport}</td>
                        <td>
                          <Pill value={device.state} tone="neutral" />
                        </td>
                        <td className="mono">
                          {device.serial_sha256
                            ? `${device.serial_sha256.slice(0, 24)}…`
                            : "not exposed"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="muted">
              raw_serials_returned: {String(listing.raw_serials_returned ?? false)}
            </p>
          </Card>
        )}
      </div>

      <Card title="Samsung Download Mode" subtitle="Pinned Heimdall detect" icon="terminal">
        <div className="form-grid form-grid-2">
          <Field label="heimdall path" hint="Used when simulated detection is off">
            <input
              className="input"
              value={heimdallPath}
              onChange={(event) => setHeimdallPath(event.target.value)}
              placeholder="heimdall.exe"
            />
          </Field>
          <div className="field">
            <span className="field-label">mode</span>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={simulatedDetect}
                onChange={(event) => setSimulatedDetect(event.target.checked)}
              />
              <span>Simulated detection (no device access)</span>
            </label>
          </div>
        </div>
        <div className="form-actions">
          <Button icon="refresh" loading={detectLoading} onClick={() => void detectSamsung()}>
            Detect Samsung device
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {detectError && <ErrorBox message={detectError} />}
        {detect && (
          <Card
            title="Samsung detection"
            subtitle="Pinned Heimdall version check"
            icon="terminal"
            actions={<Pill value={detect.simulated ? "SIMULATED" : detect.detected ? "DETECTED" : "NOT DETECTED"} />}
          >
            <p>
              Version <span className="mono">{detect.version ?? "—"}</span> · state{" "}
              <strong>{detect.state ?? "—"}</strong>
            </p>
          </Card>
        )}
      </div>
    </div>
  );
}
