import { useState } from "react";
import { apiPost } from "../api";
import {
  Button,
  Card,
  CodeBlock,
  ErrorBox,
  Field,
  KeyValue,
  PageHeader,
  Pill,
  StepList,
  safeText,
} from "../components";
import type { AvbResult, CatalogResult, RollbackResult, VabResult } from "../types";

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export function AvbPage() {
  const [image, setImage] = useState("");
  const [lockState, setLockState] = useState("locked");
  const [key, setKey] = useState("");
  const [catalog, setCatalog] = useState("");
  const [product, setProduct] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [result, setResult] = useState<AvbResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<AvbResult>("avb", {
        action: "key-check",
        image,
        lock_state: lockState,
        key: key || null,
        catalog: catalog || null,
        product: product || null,
        device_fingerprint: fingerprint || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "AVB check failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Trust chain"
        title="AVB & Trust"
        description="Verify the vbmeta signature and chain under an explicit lock-state context, with an optional expected-key and catalog anchor."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Key check inputs" subtitle="vbmeta and trust context" icon="shield">
          <div className="form-grid">
            <Field label="vbmeta image" required>
              <input
                className="input"
                value={image}
                onChange={(event) => setImage(event.target.value)}
                placeholder="vbmeta.img"
              />
            </Field>
            <Field label="lock state" hint="Changes the trust context">
              <select
                className="input"
                value={lockState}
                onChange={(event) => setLockState(event.target.value)}
              >
                <option value="locked">locked</option>
                <option value="unlocked">unlocked</option>
                <option value="unknown">unknown</option>
              </select>
            </Field>
            <Field label="trusted key" hint="Expected avbpubkey">
              <input
                className="input mono"
                value={key}
                onChange={(event) => setKey(event.target.value)}
                placeholder="avbpubkey"
              />
            </Field>
            <Field label="catalog" hint="Source-cited device catalog">
              <input
                className="input"
                value={catalog}
                onChange={(event) => setCatalog(event.target.value)}
                placeholder="catalog.json"
              />
            </Field>
            <Field label="product" hint="Selects the catalog entry">
              <input
                className="input"
                value={product}
                onChange={(event) => setProduct(event.target.value)}
                placeholder="shiba"
              />
            </Field>
            <Field label="device fingerprint" hint="Hex64; anchors catalog matching">
              <input
                className="input mono"
                value={fingerprint}
                onChange={(event) => setFingerprint(event.target.value)}
                placeholder="hex64"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="shield" loading={loading} onClick={() => void run()}>
              Check key trust
            </Button>
          </div>
        </Card>

        <Card title="Trust model" subtitle="Context is part of the answer" icon="lock">
          <ul className="check-list">
            <li>The signature and chain are verified before any key comparison.</li>
            <li>The expected key is checked in the current lock-state context.</li>
            <li>A catalog entry can anchor the expected key to a device fingerprint.</li>
            <li>Unknown trust state is reported as UNKNOWN and blocks execution.</li>
          </ul>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Key trust result"
            subtitle="Contextual expected-key evaluation"
            icon="shield"
            actions={<Pill value={result.state ?? "UNKNOWN"} />}
          >
            <div className={`verdict-banner verdict-${(result.state ?? "unknown").toLowerCase()}`}>
              <span className="verdict-label">Trust state</span>
              <strong>{result.state ?? "UNKNOWN"}</strong>
              <p>{result.reason || "No reason reported."}</p>
            </div>
            {result.trusted_key_source && (
              <KeyValue rows={[["Trusted key source", result.trusted_key_source]]} />
            )}
          </Card>
        )}
      </div>
    </div>
  );
}

export function RollbackPage() {
  const [image, setImage] = useState("");
  const [catalog, setCatalog] = useState("");
  const [stored, setStored] = useState("");
  const [simulate, setSimulate] = useState("");
  const [result, setResult] = useState<RollbackResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<RollbackResult>("rollback", {
        action: "check",
        image,
        catalog: catalog || null,
        stored: splitList(stored),
        simulate: simulate || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollback check failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Anti-rollback"
        title="Rollback Oracle"
        description="Check whether a package would lower the device anti-rollback counter, using stored indexes or a read-only device transcript."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Rollback inputs" subtitle="vbmeta and current stored counters" icon="rollback">
          <div className="form-grid">
            <Field label="vbmeta image" required>
              <input
                className="input"
                value={image}
                onChange={(event) => setImage(event.target.value)}
                placeholder="vbmeta.img"
              />
            </Field>
            <Field label="catalog" hint="Bounds source for the oracle">
              <input
                className="input"
                value={catalog}
                onChange={(event) => setCatalog(event.target.value)}
                placeholder="catalog.json"
              />
            </Field>
            <Field label="stored indexes" hint="LOCATION=VALUE, comma-separated">
              <input
                className="input mono"
                value={stored}
                onChange={(event) => setStored(event.target.value)}
                placeholder="0=1"
              />
            </Field>
            <Field label="simulate transcript" hint="Read counters from a transcript instead">
              <input
                className="input"
                value={simulate}
                onChange={(event) => setSimulate(event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="rollback" loading={loading} onClick={() => void run()}>
              Check rollback
            </Button>
          </div>
        </Card>

        <Card title="Rollback rule" subtitle="Never trade away the way back" icon="shield">
          <ul className="check-list">
            <li>The package rollback index is compared with the stored device index.</li>
            <li>A package that lowers any counter is refused.</li>
            <li>Missing stored indexes or bounds are UNKNOWN, not optimistic.</li>
            <li>Simulated device reads are labelled SIMULATED.</li>
          </ul>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Rollback findings"
            subtitle={result.rollback_bounds_source || "Counter-by-counter comparison"}
            icon="rollback"
            actions={
              <>
                {result.simulated && <Pill value="SIMULATED" />}
                <Pill value={result.state ?? "UNKNOWN"} />
              </>
            }
          >
            <StepList
              steps={(result.findings ?? []).map((finding) => ({
                name: `Counter ${finding.counter}`,
                state: finding.state,
                detail: finding.reason,
              }))}
            />
          </Card>
        )}
      </div>
    </div>
  );
}

export function VabPage() {
  const [simulate, setSimulate] = useState("");
  const [fastboot, setFastboot] = useState("");
  const [result, setResult] = useState<VabResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<VabResult>("vab", {
        action: "status",
        simulate: simulate || null,
        fastboot: fastboot || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "VAB check failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="SR-010"
        title="Virtual A/B"
        description="Read snapshot-update-status before any write. A merged or merging snapshot is not a safe flashing state."
        actions={<Pill value="READ-ONLY" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Merge-state inputs" subtitle="Live fastboot or transcript replay" icon="vab">
          <div className="form-grid">
            <Field label="simulate transcript" hint="Replay a recorded device read">
              <input
                className="input"
                value={simulate}
                onChange={(event) => setSimulate(event.target.value)}
                placeholder="transcripts/probe.json"
              />
            </Field>
            <Field label="fastboot path" hint="Optional; auto-detected when empty">
              <input
                className="input"
                value={fastboot}
                onChange={(event) => setFastboot(event.target.value)}
                placeholder="auto-detect"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="vab" loading={loading} onClick={() => void run()}>
              Check merge state
            </Button>
          </div>
        </Card>

        <Card title="Gate meaning" subtitle="Snapshot state is a safety gate" icon="shield">
          <ul className="check-list">
            <li>Only a clean, non-merging snapshot state may proceed.</li>
            <li>An unreadable status is UNKNOWN and blocks.</li>
            <li>Dynamic-partition mode is available through `cairn vab dynpart`.</li>
            <li>Modeled cancel and merge flows are simulator-only with typed approval.</li>
          </ul>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Merge state"
            subtitle="snapshot-update-status gate (SR-010)"
            icon="vab"
            actions={<Pill value={result.state ?? "UNKNOWN"} />}
          >
            <KeyValue
              rows={[
                ["snapshot-update-status", <span className="mono">{safeText(result.value)}</span>],
                ["Gate", <Pill value={result.state ?? "UNKNOWN"} />],
                ["Detail", result.detail || "—"],
              ]}
            />
          </Card>
        )}
      </div>
    </div>
  );
}

export function CatalogPage() {
  const [action, setAction] = useState("check");
  const [catalog, setCatalog] = useState("");
  const [key, setKey] = useState("");
  const [signature, setSignature] = useState("");
  const [result, setResult] = useState<CatalogResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const payload = await apiPost<CatalogResult>("catalog", {
        action,
        catalog,
        key: key || null,
        signature: signature || null,
      });
      setResult(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Catalog action failed");
    } finally {
      setLoading(false);
    }
  }

  const devices = result?.devices;

  return (
    <div className="page">
      <PageHeader
        eyebrow="Source-cited anchoring"
        title="Catalog"
        description="Validate, sign, or verify a device catalog. Catalog entries anchor fingerprints and expected keys to cited sources."
        actions={<Pill value="LOCAL" tone="info" />}
      />

      <div className="two-col two-col-form">
        <Card title="Catalog action" subtitle="Check, sign, or verify" icon="catalog">
          <div className="form-grid">
            <Field label="action">
              <select
                className="input"
                value={action}
                onChange={(event) => setAction(event.target.value)}
              >
                <option value="check">check</option>
                <option value="sign">sign</option>
                <option value="verify">verify</option>
              </select>
            </Field>
            <Field label="catalog file" required>
              <input
                className="input"
                value={catalog}
                onChange={(event) => setCatalog(event.target.value)}
                placeholder="catalog.json"
              />
            </Field>
            <Field label="key file" hint="Required for sign and verify">
              <input
                className="input"
                value={key}
                onChange={(event) => setKey(event.target.value)}
                placeholder="catalog.key"
              />
            </Field>
            <Field label="signature file" hint="Optional for verify">
              <input
                className="input"
                value={signature}
                onChange={(event) => setSignature(event.target.value)}
                placeholder="catalog.sig"
              />
            </Field>
          </div>
          <div className="form-actions">
            <Button icon="catalog" loading={loading} onClick={() => void run()}>
              Run catalog action
            </Button>
          </div>
        </Card>

        <Card title="Catalog contract" subtitle="Evidence, not marketing data" icon="shield">
          <ul className="check-list">
            <li>Each device record cites a source for its fingerprint and key anchor.</li>
            <li>Signatures are detached and verified against a supplied key.</li>
            <li>Catalog validation is strict; malformed records fail closed.</li>
            <li>Catalog data is untrusted input and never drives the write path alone.</li>
          </ul>
        </Card>
      </div>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result && (
          <Card
            title="Catalog result"
            subtitle={devices ? `${devices.length} device records` : `Action: ${action}`}
            icon="catalog"
            actions={<Pill value="TRUE" />}
          >
            {devices ? (
              <>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Product</th>
                        <th>Fingerprint</th>
                        <th>Source</th>
                      </tr>
                    </thead>
                    <tbody>
                      {devices.map((device) => (
                        <tr key={`${device.product}-${device.fingerprint_sha256}`}>
                          <td>
                            <strong>{device.product}</strong>
                          </td>
                          <td className="mono">{device.fingerprint_sha256.slice(0, 16)}…</td>
                          <td className="muted">{device.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="muted">{result.packages?.length ?? 0} package entries</p>
              </>
            ) : (
              <CodeBlock value={result} />
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
