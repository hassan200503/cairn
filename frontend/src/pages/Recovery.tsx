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
import type { RecoveryBackupResult, RecoveryDrillResult } from "../types";

type Mode = "backup" | "drill";

type RecoveryResult =
  | { kind: "backup"; data: RecoveryBackupResult }
  | { kind: "drill"; data: RecoveryDrillResult };

export function RecoveryPage() {
  const [mode, setMode] = useState<Mode>("backup");
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RecoveryResult | null>(null);
  const [loading, setLoading] = useState(false);

  const [bkPartition, setBkPartition] = useState("");
  const [bkAsset, setBkAsset] = useState("");
  const [bkVault, setBkVault] = useState("");
  const [bkPass, setBkPass] = useState("");
  const [bkProduct, setBkProduct] = useState("");
  const [bkSerial, setBkSerial] = useState("");
  const [bkFingerprint, setBkFingerprint] = useState("");

  const [drPartition, setDrPartition] = useState("");
  const [drAsset, setDrAsset] = useState("");
  const [drSha, setDrSha] = useState("");
  const [drVault, setDrVault] = useState("");
  const [drProduct, setDrProduct] = useState("");
  const [drSerial, setDrSerial] = useState("");
  const [drFingerprint, setDrFingerprint] = useState("");
  const [drPass, setDrPass] = useState("");
  const [drOtherSerial, setDrOtherSerial] = useState("");
  const [drOtherFingerprint, setDrOtherFingerprint] = useState("");
  const [drLastResort, setDrLastResort] = useState("");
  const [drSimulate, setDrSimulate] = useState("");

  async function runBackup() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await apiPost<RecoveryBackupResult>("recovery", {
        action: "backup",
        partition: bkPartition,
        asset: bkAsset,
        vault: bkVault,
        passphrase_file: bkPass,
        product: bkProduct,
        serial_sha256: bkSerial,
        device_fingerprint: bkFingerprint,
      });
      setResult({ kind: "backup", data });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Vault backup failed");
    } finally {
      setLoading(false);
    }
  }

  async function runDrill() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await apiPost<RecoveryDrillResult>("recovery", {
        action: "drill",
        partition: drPartition,
        asset: drAsset,
        expected_sha256: drSha,
        vault: drVault,
        product: drProduct,
        serial_sha256: drSerial,
        device_fingerprint: drFingerprint,
        passphrase_file: drPass,
        other_serial_sha256: drOtherSerial,
        other_fingerprint: drOtherFingerprint,
        last_resort: drLastResort,
        simulate: drSimulate,
      });
      setResult({ kind: "drill", data });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Recovery drill failed");
    } finally {
      setLoading(false);
    }
  }

  function switchMode(next: Mode) {
    setMode(next);
    setError(null);
    setResult(null);
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Encrypted, device-bound vault"
        title="Recovery Kit"
        description="Create a device-bound backup vault, then prove restore and cross-device refusal with the M6 drill. Passing the drill is necessary but not sufficient for real writes."
        actions={<Pill value="SR-009" tone="info" />}
      />

      <div className="segmented" role="tablist" aria-label="Recovery action">
        <button
          type="button"
          role="tab"
          aria-selected={mode === "backup"}
          className={mode === "backup" ? "active" : ""}
          onClick={() => switchMode("backup")}
        >
          Vault backup
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "drill"}
          className={mode === "drill" ? "active" : ""}
          onClick={() => switchMode("drill")}
        >
          M6 recovery drill
        </button>
      </div>

      {mode === "backup" ? (
        <Card
          title="Create vault backup"
          subtitle="Encrypt a partition image and bind it to one device"
          icon="recovery"
        >
          <div className="form-section">
            <div className="form-section-title">Asset & vault</div>
            <div className="form-grid form-grid-3">
              <Field label="partition" required>
                <input
                  className="input"
                  value={bkPartition}
                  onChange={(event) => setBkPartition(event.target.value)}
                  placeholder="persist"
                />
              </Field>
              <Field label="asset image" required>
                <input
                  className="input"
                  value={bkAsset}
                  onChange={(event) => setBkAsset(event.target.value)}
                  placeholder="persist.img"
                />
              </Field>
              <Field label="vault output" required>
                <input
                  className="input"
                  value={bkVault}
                  onChange={(event) => setBkVault(event.target.value)}
                  placeholder="vault.json"
                />
              </Field>
              <Field label="passphrase file" hint="Path to a passphrase file" required>
                <input
                  className="input"
                  type="password"
                  value={bkPass}
                  onChange={(event) => setBkPass(event.target.value)}
                  placeholder="passphrase.txt"
                />
              </Field>
            </div>
          </div>
          <div className="form-section">
            <div className="form-section-title">Device binding</div>
            <div className="form-grid form-grid-3">
              <Field label="product" required>
                <input
                  className="input"
                  value={bkProduct}
                  onChange={(event) => setBkProduct(event.target.value)}
                  placeholder="shiba"
                />
              </Field>
              <Field label="serial sha256" hint="Hex64; never the raw serial" required>
                <input
                  className="input mono"
                  value={bkSerial}
                  onChange={(event) => setBkSerial(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="device fingerprint" hint="Hex64 device fingerprint hash" required>
                <input
                  className="input mono"
                  value={bkFingerprint}
                  onChange={(event) => setBkFingerprint(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
            </div>
          </div>
          <div className="form-actions">
            <Button icon="lock" loading={loading} onClick={() => void runBackup()}>
              Create vault backup
            </Button>
            <span className="muted">Encrypts locally; never transmits the passphrase.</span>
          </div>
        </Card>
      ) : (
        <Card
          title="M6 recovery drill"
          subtitle="SIMULATED: proves backup, restore, and the cross-device refusal"
          icon="shield"
        >
          <div className="form-section">
            <div className="form-section-title">Restore target</div>
            <div className="form-grid form-grid-3">
              <Field label="partition" required>
                <input
                  className="input"
                  value={drPartition}
                  onChange={(event) => setDrPartition(event.target.value)}
                  placeholder="persist"
                />
              </Field>
              <Field label="asset image" required>
                <input
                  className="input"
                  value={drAsset}
                  onChange={(event) => setDrAsset(event.target.value)}
                  placeholder="persist.img"
                />
              </Field>
              <Field label="expected asset sha256" required>
                <input
                  className="input mono"
                  value={drSha}
                  onChange={(event) => setDrSha(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="vault" required>
                <input
                  className="input"
                  value={drVault}
                  onChange={(event) => setDrVault(event.target.value)}
                  placeholder="vault.json"
                />
              </Field>
              <Field label="passphrase file" required>
                <input
                  className="input"
                  type="password"
                  value={drPass}
                  onChange={(event) => setDrPass(event.target.value)}
                  placeholder="passphrase.txt"
                />
              </Field>
              <Field label="simulate transcript" required>
                <input
                  className="input"
                  value={drSimulate}
                  onChange={(event) => setDrSimulate(event.target.value)}
                  placeholder="transcripts/restore.json"
                />
              </Field>
            </div>
          </div>
          <div className="form-section">
            <div className="form-section-title">Device identity</div>
            <div className="form-grid form-grid-3">
              <Field label="product" required>
                <input
                  className="input"
                  value={drProduct}
                  onChange={(event) => setDrProduct(event.target.value)}
                  placeholder="shiba"
                />
              </Field>
              <Field label="serial sha256" required>
                <input
                  className="input mono"
                  value={drSerial}
                  onChange={(event) => setDrSerial(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="device fingerprint" required>
                <input
                  className="input mono"
                  value={drFingerprint}
                  onChange={(event) => setDrFingerprint(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="other serial sha256" hint="Must be refused" required>
                <input
                  className="input mono"
                  value={drOtherSerial}
                  onChange={(event) => setDrOtherSerial(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="other fingerprint" hint="Must be refused" required>
                <input
                  className="input mono"
                  value={drOtherFingerprint}
                  onChange={(event) => setDrOtherFingerprint(event.target.value)}
                  placeholder="hex64"
                />
              </Field>
              <Field label="last-resort recovery path" required>
                <input
                  className="input"
                  value={drLastResort}
                  onChange={(event) => setDrLastResort(event.target.value)}
                  placeholder="EDL 9008 + signed factory image"
                />
              </Field>
            </div>
          </div>
          <div className="callout callout-warn">
            <strong>Simulator only.</strong>
            <span>
              The drill writes only into the transcript simulator. Real M6 also requires the
              external crypto and safety reviews (KU-032).
            </span>
          </div>
          <div className="form-actions">
            <Button icon="play" loading={loading} onClick={() => void runDrill()}>
              Run drill (SIMULATED)
            </Button>
          </div>
        </Card>
      )}

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {result?.kind === "backup" && (
          <Card
            title="Vault backup"
            subtitle="Encrypted and device-bound"
            icon="recovery"
            actions={<Pill value="TRUE" />}
          >
            <KeyValue
              rows={[
                ["Vault", <span className="mono">{result.data.vault ?? "—"}</span>],
                ["Partition", result.data.partition ?? "—"],
                ["SHA-256", <span className="mono">{result.data.sha256 ?? "—"}</span>],
              ]}
            />
            {result.data.refusal && <p className="muted">{result.data.refusal}</p>}
          </Card>
        )}
        {result?.kind === "drill" && (
          <Card
            title="M6 drill result"
            subtitle="Backup, restore, and cross-device refusal"
            icon="shield"
            actions={
              <>
                <Pill value="SIMULATED" />
                <Pill value={result.data.verdict ?? "UNKNOWN"} />
              </>
            }
          >
            <StepList
              steps={(result.data.steps ?? []).map((step) => ({
                name: step.name,
                state: step.state,
                detail: step.detail,
              }))}
            />
            <div className="drill-flags">
              <div className={result.data.same_device_restored ? "flag flag-good" : "flag flag-bad"}>
                <span>Same-device restored</span>
                <strong>{String(Boolean(result.data.same_device_restored))}</strong>
              </div>
              <div className={result.data.cross_device_refused ? "flag flag-good" : "flag flag-bad"}>
                <span>Cross-device refused</span>
                <strong>{String(Boolean(result.data.cross_device_refused))}</strong>
              </div>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
