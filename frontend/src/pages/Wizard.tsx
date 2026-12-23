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
import { useArtifacts } from "../hooks";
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
  const { artifacts } = useArtifacts();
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
      if (!form.package || !form.index) {
        setError("Choose a package artifact and a hash index artifact.");
        return;
      }
      const payload = await apiPost<WizardResult>("wizard", {
        package_artifact: form.package,
        index_artifact: form.index,
        state: form.state || undefined,
        fastboot: form.fastboot || null,
        serial: form.serial || null,
        simulate_artifact: form.simulate || undefined,
        device_fingerprint: form.device_fingerprint || null,
        vbmeta_artifact: form.vbmeta || undefined,
        catalog_artifact: form.catalog || undefined,
        catalog_key_artifact: form.catalog_key || undefined,
        catalog_signature_artifact: form.catalog_signature || undefined,
        lock_state: form.lock_state || null,
        key: form.key || null,
        approval_artifact: form.approval || undefined,
        approval_key_artifact: form.approval_key || undefined,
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
        subtitle="Required package and hash index artifacts; everything else narrows the evidence"
        icon="wizard"
      >
        <div className="form-section">
          <div className="form-section-title">Package & session</div>
          <div className="form-grid form-grid-3">
            <ArtifactSelect
              label="package artifact"
              kind="package"
              value={form.package}
              onChange={(value) => set("package", value)}
              artifacts={artifacts}
              optional={false}
              hint="Upload the factory zip or OTA package in Artifacts"
            />
            <ArtifactSelect
              label="hash index artifact"
              kind="index"
              value={form.index}
              onChange={(value) => set("index", value)}
              artifacts={artifacts}
              optional={false}
              hint="Expected package and entry hashes"
            />
            <Field label="session state path" hint="Optional; leave empty for a server-managed session">
              <input
                className="input"
                value={form.state}
                onChange={(event) => set("state", event.target.value)}
                placeholder="server-managed"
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
            <ArtifactSelect
              label="simulate transcript artifact"
              kind="transcript"
              value={form.simulate}
              onChange={(value) => set("simulate", value)}
              artifacts={artifacts}
              hint="Replay a scrubbed device transcript"
            />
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
            <ArtifactSelect
              label="vbmeta image artifact"
              kind="vbmeta"
              value={form.vbmeta}
              onChange={(value) => set("vbmeta", value)}
              artifacts={artifacts}
              hint="AVB metadata for trust and rollback"
            />
          </div>
        </div>

        <div className="form-section">
          <div className="form-section-title">Trust & approval</div>
          <div className="form-grid form-grid-3">
            <ArtifactSelect
              label="device catalog artifact"
              kind="catalog"
              value={form.catalog}
              onChange={(value) => set("catalog", value)}
              artifacts={artifacts}
              hint="Source-cited anchoring records"
            />
            <ArtifactSelect
              label="catalog key artifact"
              kind="catalog_key"
              value={form.catalog_key}
              onChange={(value) => set("catalog_key", value)}
              artifacts={artifacts}
              hint="Signature verification key"
            />
            <ArtifactSelect
              label="catalog signature artifact"
              kind="catalog_signature"
              value={form.catalog_signature}
              onChange={(value) => set("catalog_signature", value)}
              artifacts={artifacts}
              hint="Detached signature file"
            />
            <Field label="expected key" hint="Path to an avbpubkey trusted for this device">
              <input
                className="input mono"
                value={form.key}
                onChange={(event) => set("key", event.target.value)}
                placeholder="avbpubkey"
              />
            </Field>
            <ArtifactSelect
              label="approval token artifact"
              kind="approval_token"
              value={form.approval}
              onChange={(value) => set("approval", value)}
              artifacts={artifacts}
              hint="Optional session-bound approval"
            />
            <ArtifactSelect
              label="approval key artifact"
              kind="approval_key"
              value={form.approval_key}
              onChange={(value) => set("approval_key", value)}
              artifacts={artifacts}
              hint="Key used to verify the approval token"
            />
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
          <span className="muted">Writes only the session artifact; never the device.</span>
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
              <KeyValue
                rows={[
                  [
                    "Session artifact",
                    <span className="mono">
                      {result.session_artifact?.id ?? result.state_path ?? "—"}
                    </span>,
                  ],
                ]}
              />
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
