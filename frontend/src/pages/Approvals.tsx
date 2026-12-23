import { useState } from "react";
import { apiPost } from "../api";
import {
  ArtifactSelect,
  Button,
  Card,
  CodeBlock,
  ErrorBox,
  Field,
  PageHeader,
  Pill,
} from "../components";
import { useArtifacts } from "../hooks";
import type { SamsungApprovalResult } from "../types";

type Json = Record<string, unknown>;

export function ApprovalsPage() {
  const { artifacts, refresh } = useArtifacts();

  // Fastboot plan approval
  const [keyId, setKeyId] = useState("");
  const [tokenId, setTokenId] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [packageId, setPackageId] = useState("");
  const [indexId, setIndexId] = useState("");
  const [nonce, setNonce] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [operator, setOperator] = useState("");
  const [reason, setReason] = useState("");
  const [fastbootResult, setFastbootResult] = useState<Json | null>(null);
  const [fastbootLabel, setFastbootLabel] = useState("Approval result");
  const [fastbootError, setFastbootError] = useState<string | null>(null);
  const [fastbootLoading, setFastbootLoading] = useState<string | null>(null);

  // Samsung approval
  const [samsungKeyId, setSamsungKeyId] = useState("");
  const [samsungPlanId, setSamsungPlanId] = useState("");
  const [samsungTokenId, setSamsungTokenId] = useState("");
  const [deviceModel, setDeviceModel] = useState("");
  const [binaryFloor, setBinaryFloor] = useState("");
  const [consent, setConsent] = useState("");
  const [samsungResult, setSamsungResult] = useState<SamsungApprovalResult | null>(null);
  const [samsungLabel, setSamsungLabel] = useState("Samsung approval result");
  const [samsungError, setSamsungError] = useState<string | null>(null);
  const [samsungLoading, setSamsungLoading] = useState<string | null>(null);

  async function fastbootAction(action: string) {
    setFastbootLoading(action);
    setFastbootError(null);
    setFastbootResult(null);
    setFastbootLabel(`Approval ${action}`);
    try {
      const body: Record<string, unknown> = { action };
      if (action === "issue" || action === "verify") {
        body.operator = operator;
        body.reason = reason;
        if (action === "verify") body.operator = operator || "operator";
        if (action === "verify") body.reason = reason || "verification";
      }
      if (action === "issue" || action === "verify") {
        if (sessionId) body.session_artifact = sessionId;
        else {
          body.package_artifact = packageId;
          body.index_artifact = indexId;
          body.nonce = nonce;
          body.device_fingerprint = fingerprint;
        }
        body.key_artifact = keyId;
        if (action === "verify") {
          body.token_artifact = tokenId;
        }
      }
      if (action === "inspect") {
        body.key_artifact = keyId;
        body.token_artifact = tokenId;
      }
      const payload = await apiPost<Json>("approval", body);
      setFastbootResult(payload);
      if (action === "keygen") {
        const stored = payload.key_artifact as { id?: string } | undefined;
        if (stored?.id) setKeyId(stored.id);
      }
      if (action === "issue") {
        const stored = payload.token_artifact as { id?: string } | undefined;
        if (stored?.id) setTokenId(stored.id);
      }
      await refresh();
    } catch (err) {
      setFastbootError(err instanceof Error ? err.message : "Approval operation failed");
    } finally {
      setFastbootLoading(null);
    }
  }

  async function samsungAction(approvalAction: string) {
    setSamsungLoading(approvalAction);
    setSamsungError(null);
    setSamsungResult(null);
    setSamsungLabel(`Samsung approval ${approvalAction}`);
    try {
      const body: Record<string, unknown> = {
        action: "approval",
        approval_action: approvalAction,
      };
      if (approvalAction === "inspect") {
        body.key_artifact = samsungKeyId;
        body.token_artifact = samsungTokenId;
      } else {
        body.plan_artifact = samsungPlanId;
        body.device_model = deviceModel;
        body.device_binary_floor = binaryFloor === "" ? undefined : Number(binaryFloor);
        body.consent = consent;
        if (approvalAction === "issue" || approvalAction === "verify") {
          body.key_artifact = samsungKeyId;
        }
        if (approvalAction === "verify") body.token_artifact = samsungTokenId;
        if (approvalAction === "issue") {
          body.operator = operator;
          body.reason = reason;
        }
      }
      const payload = await apiPost<SamsungApprovalResult>("samsung", body);
      setSamsungResult(payload);
      if (approvalAction === "keygen") {
        if (payload.key_artifact?.id) setSamsungKeyId(payload.key_artifact.id);
      }
      if (approvalAction === "issue") {
        if (payload.token_artifact?.id) setSamsungTokenId(payload.token_artifact.id);
      }
      await refresh();
    } catch (err) {
      setSamsungError(err instanceof Error ? err.message : "Samsung approval failed");
    } finally {
      setSamsungLoading(null);
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Binding, not authorization"
        title="Approvals"
        description="Issue and verify signed approval tokens for fastboot plans and Samsung Download-Mode plans. A token binds the exact plan; independent safety checks still run before every write."
        actions={<Pill value="LOCAL KEYS" tone="neutral" />}
      />

      <Card
        title="Fastboot plan approval"
        subtitle="HMAC-SHA256 token bound to a wizard session or a package, index, and device identity"
        icon="shield"
      >
        <div className="form-actions">
          <Button
            icon="play"
            loading={fastbootLoading === "keygen"}
            onClick={() => void fastbootAction("keygen")}
          >
            Generate approval key
          </Button>
          <span className="muted">Keys and tokens are stored as workspace artifacts.</span>
        </div>

        <div className="form-section">
          <div className="form-section-title">Inputs</div>
          <div className="form-grid form-grid-3">
            <ArtifactSelect
              label="session artifact"
              kind="session"
              value={sessionId}
              onChange={setSessionId}
              artifacts={artifacts}
              hint="Preferred: a READY wizard session"
            />
            <ArtifactSelect
              label="package artifact"
              kind="package"
              value={packageId}
              onChange={setPackageId}
              artifacts={artifacts}
            />
            <ArtifactSelect
              label="index artifact"
              kind="index"
              value={indexId}
              onChange={setIndexId}
              artifacts={artifacts}
            />
            <Field label="nonce" hint="Required with a manual package binding">
              <input className="input mono" value={nonce} onChange={(event) => setNonce(event.target.value)} placeholder="32 hex chars" />
            </Field>
            <Field label="device fingerprint" hint="Required with a manual package binding">
              <input
                className="input mono"
                value={fingerprint}
                onChange={(event) => setFingerprint(event.target.value)}
                placeholder="hex64"
              />
            </Field>
            <ArtifactSelect
              label="approval key artifact"
              kind="approval_key"
              value={keyId}
              onChange={setKeyId}
              artifacts={artifacts}
            />
            <ArtifactSelect
              label="approval token artifact"
              kind="approval_token"
              value={tokenId}
              onChange={setTokenId}
              artifacts={artifacts}
            />
            <Field label="operator" hint="Required to issue">
              <input className="input" value={operator} onChange={(event) => setOperator(event.target.value)} placeholder="technician" />
            </Field>
            <Field label="reason" hint="At least 8 characters to issue">
              <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} placeholder="why this write is approved" />
            </Field>
          </div>
        </div>

        <div className="form-actions">
          <Button
            variant="secondary"
            icon="play"
            loading={fastbootLoading === "issue"}
            onClick={() => void fastbootAction("issue")}
          >
            Issue token
          </Button>
          <Button
            variant="secondary"
            icon="shield"
            loading={fastbootLoading === "verify"}
            onClick={() => void fastbootAction("verify")}
          >
            Verify token
          </Button>
          <Button
            variant="ghost"
            icon="search"
            loading={fastbootLoading === "inspect"}
            onClick={() => void fastbootAction("inspect")}
          >
            Inspect token
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {fastbootError && <ErrorBox message={fastbootError} />}
        {fastbootResult && (
          <Card title={fastbootLabel} icon="shield">
            <CodeBlock value={fastbootResult} maxHeight={320} />
          </Card>
        )}
      </div>

      <Card
        title="Samsung plan approval (KU-036)"
        subtitle="Binds the plan hash, PIT, every image hash, model, binary floor, Heimdall version, and wipe consent"
        icon="terminal"
      >
        <div className="form-actions">
          <Button
            icon="play"
            loading={samsungLoading === "keygen"}
            onClick={() => void samsungAction("keygen")}
          >
            Generate approval key
          </Button>
        </div>
        <div className="form-section">
          <div className="form-section-title">Inputs</div>
          <div className="form-grid form-grid-3">
            <ArtifactSelect
              label="Samsung plan artifact"
              kind="samsung_plan"
              value={samsungPlanId}
              onChange={setSamsungPlanId}
              artifacts={artifacts}
            />
            <ArtifactSelect
              label="approval key artifact"
              kind="approval_key"
              value={samsungKeyId}
              onChange={setSamsungKeyId}
              artifacts={artifacts}
            />
            <ArtifactSelect
              label="Samsung token artifact"
              kind="samsung_approval_token"
              value={samsungTokenId}
              onChange={setSamsungTokenId}
              artifacts={artifacts}
            />
            <Field label="device model" hint="As shown in Download Mode, for example SM-A065F">
              <input className="input mono" value={deviceModel} onChange={(event) => setDeviceModel(event.target.value)} placeholder="SM-A065F" />
            </Field>
            <Field label="device binary floor" hint="Knox binary floor read from the device">
              <input
                className="input"
                type="number"
                min={0}
                value={binaryFloor}
                onChange={(event) => setBinaryFloor(event.target.value)}
                placeholder="5"
              />
            </Field>
            <Field label="wipe consent" hint="Exact sentence for a wiping CSC plan; empty for HOME_CSC">
              <input className="input" value={consent} onChange={(event) => setConsent(event.target.value)} placeholder="only when the plan wipes" />
            </Field>
            <Field label="operator" hint="Required to issue">
              <input className="input" value={operator} onChange={(event) => setOperator(event.target.value)} placeholder="technician" />
            </Field>
            <Field label="reason" hint="At least 8 characters to issue">
              <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} placeholder="why this Samsung write is approved" />
            </Field>
          </div>
        </div>
        <div className="form-actions">
          <Button
            variant="secondary"
            icon="play"
            loading={samsungLoading === "issue"}
            onClick={() => void samsungAction("issue")}
          >
            Issue token
          </Button>
          <Button
            variant="secondary"
            icon="shield"
            loading={samsungLoading === "verify"}
            onClick={() => void samsungAction("verify")}
          >
            Verify token
          </Button>
          <Button
            variant="ghost"
            icon="search"
            loading={samsungLoading === "inspect"}
            onClick={() => void samsungAction("inspect")}
          >
            Inspect token
          </Button>
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {samsungError && <ErrorBox message={samsungError} />}
        {samsungResult && (
          <Card
            title={samsungLabel}
            icon="terminal"
            actions={samsungResult.state ? <Pill value={samsungResult.state} /> : undefined}
          >
            <CodeBlock value={samsungResult} maxHeight={320} />
          </Card>
        )}
      </div>
    </div>
  );
}
