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
import type { WizardResult } from "../types";

interface WizardForm {
  package: string;
  index: string;
  state: string;
  vbmeta: string;
  catalog: string;
  catalog_key: string;
  catalog_signature: string;
  fastboot: string;
  serial: string;
  simulate: string;
  lock_state: string;
  device_fingerprint: string;
  key: string;
  approval: string;
  approval_key: string;
  stored: string;
  chain: string;
  resume: boolean;
}

const INITIAL: WizardForm = {
  package: "",
  index: "",
  state: "",
  vbmeta: "",
  catalog: "",
  catalog_key: "",
  catalog_signature: "",
  fastboot: "",
  serial: "",
  simulate: "",
  lock_state: "",
  device_fingerprint: "",
  key: "",
  approval: "",
  approval_key: "",
  stored: "",
  chain: "",
  resume: false,
};

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export function WizardPage() {
  const [form, setForm] = useState<WizardForm>(INITIAL);
  const [result, setResult] = useState<WizardResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  function set<K extends keyof WizardForm>(key: K, value: WizardForm[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<WizardResult>("wizard", {
        package: form.package,
        index: form.index,
        state: form.state,
        fastboot: form.fastboot || null,
        serial: form.serial || null,
        simulate: form.simulate || null,
        device_fingerprint: form.device_fingerprint || null,
        vbmeta: form.vbmeta || null,
        catalog: form.catalog || null,
        catalog_key: form.catalog_key || null,
        catalog_signature: form.catalog_signature || null,
        lock_state: form.lock_state || null,
        key: form.key || null,
        approval: form.approval || null,
        approval_key: form.approval_key || null,
        stored: splitList(form.stored),
        chain: splitList(form.chain),
        resume: form.resume,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Preflight failed");
    } finally {
      setLoading(false);
    }
  }

  const verdict = result?.pre_safety?.verdict;
  const blocking = result?.pre_safety?.blocking ?? [];
  const blockingRules = (result?.pre_safety?.rules ?? []).filter(
    (rule) => rule.rule_id && blocking.includes(rule.rule_id),
  );

  return (
    <div className="page">
      <PageHeader
        eyebrow="Hero path · resumable · read-only"
        title="Preflight Wizard"
        description="Run the full evidence pipeline: host checks, package hashing, provenance, device probe, AVB trust, rollback, Virtual A/B, recovery readiness, planning, and safety. Nothing is written."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <Card
        title="Preflight inputs"
        subtitle="Required package, hash index, and session state; everything else narrows the evidence"
        icon="wizard"
      >
        <div className="form-section">
          <div className="form-section-title">Package & session</div>
          <div className="form-grid form-grid-3">
            <Field label="package" hint="Factory zip or OTA package" required>
              <input
                className="input"
                value={form.package}
                onChange={(event) => set("package", event.target.value)}
                placeholder="factory.zip"
              />
            </Field>
            <Field label="hash index" hint="Expected package and entry hashes" required>
              <input
                className="input"
                value={form.index}
                onChange={(event) => set("index", event.target.value)}
                placeholder="index.json"
              />
            </Field>
            <Field label="session state" hint="Resumable JSON session path" required>
              <input
                className="input"
                value={form.state}
                onChange={(event) => set("state", event.target.value)}
                placeholder="session.json"
              />
            </Field>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Device & evidence</div>
          <div className="form-grid form-grid-3">
            <Field label="fastboot path" hint="Optional; auto-detected when empty">
              <input
                className="input"
                value={form.fastboot}
                onChange={(event) => set("fastboot", event.target.value)}
                placeholder="auto-detect"
              />
            </Field>
            <Field label="serial" hint="Optional device serial filter">
              <input
                className="input"
                value={form.serial}
                onChange={(event) => set("serial", event.target.value)}
                placeholder="optional"
              />
            </Field>
            <Field label="simulate transcript" hint="Replay a scrubbed device transcript">
              <input
                className="input"
                value={form.simulate}
                onChange={(event) => set("simulate", event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </Field>
            <Field label="lock state" hint="Bootloader lock context">
              <select
                className="input"
                value={form.lock_state}
                onChange={(event) => set("lock_state", event.target.value)}
              >
                <option value="">not specified</option>
                <option value="locked">locked</option>
                <option value="unlocked">unlocked</option>
                <option value="unknown">unknown</option>
              </select>
            </Field>
            <Field label="device fingerprint" hint="Hex64; anchors the catalog record">
              <input
                className="input mono"
                value={form.device_fingerprint}
                onChange={(event) => set("device_fingerprint", event.target.value)}
                placeholder="hex64"
              />
            </Field>
            <Field label="vbmeta image" hint="AVB metadata for trust and rollback">
              <input
                className="input"
                value={form.vbmeta}
                onChange={(event) => set("vbmeta", event.target.value)}
                placeholder="vbmeta.img"
              />
            </Field>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Trust & approval</div>
          <div className="form-grid form-grid-3">
            <Field label="device catalog" hint="Source-cited anchoring records">
              <input
                className="input"
                value={form.catalog}
                onChange={(event) => set("catalog", event.target.value)}
                placeholder="catalog.json"
              />
            </Field>
            <Field label="catalog key file" hint="Signature verification key">
              <input
                className="input"
                value={form.catalog_key}
                onChange={(event) => set("catalog_key", event.target.value)}
                placeholder="catalog.key"
              />
            </Field>
            <Field label="catalog signature" hint="Detached signature file">
              <input
                className="input"
                value={form.catalog_signature}
                onChange={(event) => set("catalog_signature", event.target.value)}
                placeholder="catalog.sig"
              />
            </Field>
            <Field label="expected key" hint="avbpubkey trusted for this device">
              <input
                className="input mono"
                value={form.key}
                onChange={(event) => set("key", event.target.value)}
                placeholder="avbpubkey"
              />
            </Field>
            <Field label="approval token" hint="Optional session-bound approval">
              <input
                className="input"
                value={form.approval}
                onChange={(event) => set("approval", event.target.value)}
                placeholder="token.json"
              />
            </Field>
            <Field label="approval key" hint="Key used to verify the approval token">
              <input
                className="input"
                value={form.approval_key}
                onChange={(event) => set("approval_key", event.target.value)}
                placeholder="approval.key"
              />
            </Field>
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Advanced evidence</div>
          <div className="form-grid form-grid-2">
            <Field label="stored rollback" hint="LOCATION=VALUE, comma-separated">
              <input
                className="input mono"
                value={form.stored}
                onChange={(event) => set("stored", event.target.value)}
                placeholder="0=1,3=3"
              />
            </Field>
            <Field label="chain images" hint="NAME=PATH, comma-separated">
              <input
                className="input mono"
                value={form.chain}
                onChange={(event) => set("chain", event.target.value)}
                placeholder="boot=boot.img"
              />
            </Field>
          </div>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={form.resume}
              onChange={(event) => set("resume", event.target.checked)}
            />
            <span>Resume an existing session instead of starting a new one</span>
          </label>
        </div>

        <div className="form-actions">
          <Button icon="play" loading={loading} onClick={() => void run()}>
            Run preflight
          </Button>
          <span className="muted">Writes only the session state file; never the device.</span>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <>
            <Card
              title="Preflight stages"
              subtitle="Each stage reports an explicit outcome"
              icon="wizard"
              actions={
                <>
                  <Pill value={result.outcome ?? "UNKNOWN"} />
                  {result.exit_code !== undefined && (
                    <span className="exit-code">exit {result.exit_code}</span>
                  )}
                </>
              }
            >
              <StepList
                steps={(result.stages ?? []).map((stage) => ({
                  name: stage.title ?? stage.stage,
                  state: stage.outcome,
                  detail: stage.detail,
                  meta: stage.duration_ms !== undefined ? `${stage.duration_ms} ms` : undefined,
                }))}
              />
              {result.state_path && (
                <KeyValue rows={[["Session state", <span className="mono">{result.state_path}</span>]]} />
              )}
            </Card>

            {result.pre_safety && (
              <Card
                title="Safety verdict"
                subtitle="The plan is only executable when this gate allows it"
                icon="shield"
                actions={<Pill value={verdict ?? "UNKNOWN"} />}
              >
                <div className={`verdict-banner verdict-${(verdict ?? "unknown").toLowerCase()}`}>
                  <span className="verdict-label">Preflight safety</span>
                  <strong>{verdict ?? "UNKNOWN"}</strong>
                  <p>
                    {blocking.length
                      ? `Blocking rules: ${blocking.join(", ")}`
                      : result.pre_safety.reasons?.length
                        ? result.pre_safety.reasons.join("; ")
                        : "No blocking rules were reported."}
                  </p>
                  {blockingRules.length > 0 && (
                    <ul className="verdict-reasons">
                      {blockingRules.map((rule) => (
                        <li key={rule.rule_id}>
                          <span className="mono">{rule.rule_id}</span> {rule.reason}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </Card>
            )}
          </>
        )}
      </div>
    </div>
  );
}
