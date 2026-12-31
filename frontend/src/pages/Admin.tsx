import { useCallback, useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { ApiError, adminGetStatus, adminPost, setAdminSession } from "../api";
import { Button, Card, EmptyState, ErrorBox, Field, KeyValue, PageHeader, Pill } from "../components";
import { Icon } from "../icons";
import type {
  AdminPasskey,
  AdminStatus,
  AiModelItem,
  AiProviderTestResult,
  AiProviderView,
  AiProvidersPayload,
} from "../types";

interface ServerCredentialDescriptor {
  type: string;
  id: string;
  transports?: string[];
}

interface ServerCreationOptions {
  challenge: string;
  rp: { name: string; id: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
  timeout?: number;
  attestation?: string;
  authenticatorSelection?: {
    authenticatorAttachment?: string;
    residentKey?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  excludeCredentials?: ServerCredentialDescriptor[];
}

interface ServerRequestOptions {
  challenge: string;
  rpId: string;
  timeout?: number;
  userVerification?: string;
  allowCredentials?: ServerCredentialDescriptor[];
}

function toBase64Url(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function describeCredentialError(error: unknown): string {
  if (error instanceof DOMException) {
    if (error.name === "NotAllowedError") {
      return "The passkey prompt was cancelled, timed out, or blocked by the browser.";
    }
    if (error.name === "InvalidStateError") {
      return "This PC's passkey is already registered on this workbench.";
    }
    if (error.name === "SecurityError") {
      return "The browser blocked the passkey request. Open the workbench from http://localhost and check the RP ID.";
    }
    if (error.name === "NotSupportedError") {
      return "This device does not have a usable platform authenticator (for example Windows Hello or Touch ID).";
    }
    return `Passkey error: ${error.message || error.name}`;
  }
  return error instanceof Error ? error.message : "The passkey operation failed.";
}

function formatContext(value: number | null): string | null {
  if (!value) return null;
  if (value >= 1_048_576) return `${Math.round(value / 1_048_576)}M ctx`;
  if (value >= 1024) return `${Math.round(value / 1024)}K ctx`;
  return `${value} ctx`;
}

function formatWhen(value: string | null | undefined): string {
  if (!value) return "never";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401;
}

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : "The request failed.";
}

function passkeyToDescriptor(credential: PublicKeyCredential): {
  id: string;
  rawId: string;
  type: string;
  response: Record<string, unknown>;
} {
  const response = credential.response;
  if ("attestationObject" in response) {
    const attestation = response as AuthenticatorAttestationResponse;
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(attestation.clientDataJSON),
        attestationObject: toBase64Url(attestation.attestationObject),
        transports: typeof attestation.getTransports === "function" ? attestation.getTransports() : [],
      },
    };
  }
  const assertion = response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(assertion.clientDataJSON),
      authenticatorData: toBase64Url(assertion.authenticatorData),
      signature: toBase64Url(assertion.signature),
      userHandle: assertion.userHandle ? toBase64Url(assertion.userHandle) : null,
    },
  };
}

export function AdminPage() {
  const [status, setStatus] = useState<AdminStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [passcode, setPasscode] = useState("");
  const [lockError, setLockError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState<"passcode" | "passkey" | null>(null);
  const [providers, setProviders] = useState<AiProvidersPayload | null>(null);
  const [providersError, setProvidersError] = useState<string | null>(null);
  const [providersBusy, setProvidersBusy] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const [passkeyNotice, setPasskeyNotice] = useState<string | null>(null);

  const authenticated = status?.authenticated === true;

  const refreshStatus = useCallback(async () => {
    try {
      const next = await adminGetStatus();
      setStatus(next);
      setStatusError(null);
      return next;
    } catch (error) {
      setStatusError(errorText(error));
      return null;
    }
  }, []);

  const loadProviders = useCallback(async () => {
    setProvidersBusy(true);
    setProvidersError(null);
    try {
      const payload = await adminPost<AiProvidersPayload>("providers", {});
      setProviders(payload);
    } catch (error) {
      if (isUnauthorized(error)) {
        setAdminSession(null);
        await refreshStatus();
      }
      setProvidersError(errorText(error));
    } finally {
      setProvidersBusy(false);
    }
  }, [refreshStatus]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const next = await adminGetStatus().catch((error: unknown) => {
        if (!cancelled) setStatusError(errorText(error));
        return null;
      });
      if (cancelled) return;
      if (next) {
        setStatus(next);
        if (next.authenticated) {
          const payload = await adminPost<AiProvidersPayload>("providers", {}).catch(
            (error: unknown) => {
              if (!cancelled) setProvidersError(errorText(error));
              return null;
            },
          );
          if (!cancelled && payload) setProviders(payload);
        }
      }
      if (!cancelled) setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  function onAuthExpired() {
    setAdminSession(null);
    setProviders(null);
    setLockError("Your admin session expired. Unlock again.");
    void refreshStatus();
  }

  async function unlockWithPasscode() {
    if (!passcode.trim()) {
      setLockError("Enter the admin passcode.");
      return;
    }
    setAuthBusy("passcode");
    setLockError(null);
    try {
      const result = await adminPost<{ session: string }>("auth/passcode", { passcode });
      setAdminSession(result.session);
      setPasscode("");
      const next = await refreshStatus();
      if (next?.authenticated) await loadProviders();
    } catch (error) {
      setLockError(errorText(error));
    } finally {
      setAuthBusy(null);
    }
  }

  async function unlockWithPasskey() {
    setAuthBusy("passkey");
    setLockError(null);
    try {
      if (!window.PublicKeyCredential) {
        throw new Error("This browser does not support WebAuthn passkeys.");
      }
      const begin = await adminPost<{ publicKey: ServerRequestOptions }>(
        "auth/passkey/login/begin",
        {},
      );
      const options: PublicKeyCredentialRequestOptions = {
        challenge: fromBase64Url(begin.publicKey.challenge),
        rpId: begin.publicKey.rpId,
        timeout: begin.publicKey.timeout,
        userVerification: (begin.publicKey.userVerification ?? "required") as UserVerificationRequirement,
        allowCredentials: (begin.publicKey.allowCredentials ?? []).map((item) => ({
          type: "public-key" as const,
          id: fromBase64Url(item.id),
          transports: item.transports as AuthenticatorTransport[] | undefined,
        })),
      };
      const credential = await navigator.credentials.get({ publicKey: options });
      if (!credential || credential.type !== "public-key") {
        throw new Error("The browser did not return a passkey credential.");
      }
      const result = await adminPost<{ session: string }>("auth/passkey/login/finish", {
        credential: passkeyToDescriptor(credential as PublicKeyCredential),
      });
      setAdminSession(result.session);
      const next = await refreshStatus();
      if (next?.authenticated) await loadProviders();
    } catch (error) {
      setLockError(describeCredentialError(error));
    } finally {
      setAuthBusy(null);
    }
  }

  async function logout() {
    try {
      await adminPost("auth/logout", {});
    } catch {
      // The local session is cleared regardless.
    }
    setAdminSession(null);
    setProviders(null);
    setPasskeyNotice(null);
    setPasskeyError(null);
    await refreshStatus();
  }

  async function registerPasskey() {
    setPasskeyBusy(true);
    setPasskeyError(null);
    setPasskeyNotice(null);
    try {
      if (!window.PublicKeyCredential) {
        throw new Error("This browser does not support WebAuthn passkeys.");
      }
      const begin = await adminPost<{ publicKey: ServerCreationOptions }>(
        "passkeys/register/begin",
        {},
      );
      const selection = begin.publicKey.authenticatorSelection;
      const options: PublicKeyCredentialCreationOptions = {
        challenge: fromBase64Url(begin.publicKey.challenge),
        rp: begin.publicKey.rp,
        user: {
          id: fromBase64Url(begin.publicKey.user.id),
          name: begin.publicKey.user.name,
          displayName: begin.publicKey.user.displayName,
        },
        pubKeyCredParams: begin.publicKey.pubKeyCredParams.map((param) => ({
          type: "public-key" as const,
          alg: param.alg,
        })),
        timeout: begin.publicKey.timeout,
        attestation: (begin.publicKey.attestation ?? "none") as AttestationConveyancePreference,
        authenticatorSelection: selection
          ? {
              authenticatorAttachment: selection.authenticatorAttachment as
                | AuthenticatorAttachment
                | undefined,
              residentKey: selection.residentKey as ResidentKeyRequirement | undefined,
              requireResidentKey: selection.requireResidentKey,
              userVerification: selection.userVerification as
                | UserVerificationRequirement
                | undefined,
            }
          : undefined,
        excludeCredentials: (begin.publicKey.excludeCredentials ?? []).map((item) => ({
          type: "public-key" as const,
          id: fromBase64Url(item.id),
          transports: item.transports as AuthenticatorTransport[] | undefined,
        })),
      };
      const credential = await navigator.credentials.create({ publicKey: options });
      if (!credential || credential.type !== "public-key") {
        throw new Error("The browser did not return a passkey credential.");
      }
      const result = await adminPost<{ registered: boolean }>("passkeys/register/finish", {
        credential: passkeyToDescriptor(credential as PublicKeyCredential),
        label: passkeyLabel.trim() || "PC passkey",
      });
      if (result.registered) {
        setPasskeyLabel("");
        setPasskeyNotice("PC passkey registered. You can now sign in with this PC instead of the passcode.");
      }
      await refreshStatus();
    } catch (error) {
      if (isUnauthorized(error)) {
        onAuthExpired();
        return;
      }
      setPasskeyError(describeCredentialError(error));
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function removePasskey(id: string) {
    setPasskeyError(null);
    setPasskeyNotice(null);
    try {
      await adminPost("passkeys/remove", { id });
      await refreshStatus();
      setPasskeyNotice("Passkey removed.");
    } catch (error) {
      if (isUnauthorized(error)) {
        onAuthExpired();
        return;
      }
      setPasskeyError(errorText(error));
    }
  }

  async function providerAction(action: string, body: Record<string, unknown>) {
    try {
      const payload = await adminPost<AiProvidersPayload>(action, body);
      setProviders(payload);
      setProvidersError(null);
      return payload;
    } catch (error) {
      if (isUnauthorized(error)) {
        onAuthExpired();
      }
      throw error;
    }
  }

  async function testProvider(providerId: string) {
    try {
      return await adminPost<AiProviderTestResult>("providers/test", { provider: providerId });
    } catch (error) {
      if (isUnauthorized(error)) {
        onAuthExpired();
      }
      throw error;
    }
  }

  const localhostMissing =
    status !== null && status.webauthn.rp_id === "localhost" && !status.webauthn.host_ok;

  if (loading) {
    return (
      <div className="page">
        <PageHeader
          eyebrow="Admin · AI configuration"
          title="AI Providers"
          description="Locked admin configuration for AI providers, models, and API keys."
        />
        <Card title="Checking admin access" icon="lock">
          <p className="muted">Reading the local admin status…</p>
        </Card>
      </div>
    );
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Admin · AI configuration"
        title="AI Providers"
        description="Configure AI providers, API keys, and the active model used by AI Flash, the agent, and the advisor. Stored keys never leave this local server."
        actions={
          <>
            <Pill
              value={authenticated ? "ADMIN SESSION" : "LOCKED"}
              tone={authenticated ? "good" : "warn"}
            />
            {authenticated && (
              <Button variant="secondary" icon="lock" onClick={() => void logout()}>
                Lock admin
              </Button>
            )}
          </>
        }
      />

      {statusError && <ErrorBox message={statusError} />}
      {localhostMissing && status && (
        <div className="admin-banner admin-banner-warn" role="status">
          <Icon name="alert" size={16} />
          <span>
            You are on <span className="mono">127.0.0.1</span>. Browsers require a domain RP ID
            for passkeys. Open{" "}
            <a className="admin-link" href={`${status.webauthn.localhost_url}#admin`}>
              {status.webauthn.localhost_url}#admin
            </a>{" "}
            to use this PC&apos;s passkey. The passcode works from either address.
          </span>
        </div>
      )}

      {!authenticated ? (
        <Card
          title="Unlock admin access"
          subtitle="Passcode, or this PC's passkey after you register it"
          icon="lock"
        >
          {lockError && <ErrorBox message={lockError} />}
          <div className="admin-lock-grid">
            <section className="admin-lock-panel">
              <div className="admin-lock-icon">
                <Icon name="lock" size={24} />
              </div>
              <h3>Admin passcode</h3>
              <p className="muted">
                Generated by <span className="mono">cairn admin passcode --reset</span>. It is
                shown once and stored only as a salted hash.
              </p>
              <Field label="Passcode" hint="Four groups, for example ABCD-EFGH-JKLM-NPQR">
                <input
                  className="input mono admin-passcode-input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={passcode}
                  onChange={(event) => setPasscode(event.target.value)}
                  onKeyDown={(event: KeyboardEvent<HTMLInputElement>) => {
                    if (event.key === "Enter") void unlockWithPasscode();
                  }}
                  placeholder="XXXX-XXXX-XXXX-XXXX"
                  aria-label="Admin passcode"
                />
              </Field>
              <Button
                icon="shield"
                loading={authBusy === "passcode"}
                disabled={authBusy !== null || !status?.passcode_configured}
                onClick={() => void unlockWithPasscode()}
              >
                Unlock with passcode
              </Button>
              {status && !status.passcode_configured && (
                <p className="admin-inline-error">
                  No passcode is set. Run <span className="mono">cairn admin passcode --reset</span>{" "}
                  in a terminal, then restart the workbench.
                </p>
              )}
            </section>

            <section className="admin-lock-panel">
              <div className="admin-lock-icon admin-lock-icon-accent">
                <Icon name="shield" size={24} />
              </div>
              <h3>PC passkey</h3>
              <p className="muted">
                Use Windows Hello, Touch ID, or your device screen lock. The private key stays
                on this PC; Cairn stores only the public key.
              </p>
              <div className="admin-passkey-list">
                {(status?.passkeys ?? []).length === 0 ? (
                  <span className="muted">
                    No passkey registered. Unlock with the passcode, then register this PC&apos;s
                    passkey below.
                  </span>
                ) : (
                  <span className="muted">
                    {status?.passkeys.length} registered passkey
                    {(status?.passkeys.length ?? 0) === 1 ? "" : "s"} ready.
                  </span>
                )}
              </div>
              <Button
                variant="secondary"
                icon="shield"
                loading={authBusy === "passkey"}
                disabled={
                  authBusy !== null ||
                  (status?.passkeys.length ?? 0) === 0 ||
                  !status?.webauthn.available
                }
                onClick={() => void unlockWithPasskey()}
              >
                Sign in with PC passkey
              </Button>
              {!status?.webauthn.available && (
                <p className="muted">
                  Passkey sign-in needs the localhost address shown above.
                </p>
              )}
            </section>
          </div>
        </Card>
      ) : (
        <>
          <AdminPasskeyCard
            status={status}
            label={passkeyLabel}
            setLabel={setPasskeyLabel}
            busy={passkeyBusy}
            error={passkeyError}
            notice={passkeyNotice}
            onRegister={() => void registerPasskey()}
            onRemove={(id) => void removePasskey(id)}
          />

          {providersError && <ErrorBox message={providersError} />}
          {providers && providers.env_override.agent_env && (
            <div className="admin-banner admin-banner-warn" role="status">
              <Icon name="info" size={16} />
              <span>{providers.env_override.note}</span>
            </div>
          )}

          <Card
            title="Active AI model"
            subtitle="Used by AI Flash, the agent loop, and the OpenAI-compatible advisor"
            icon="brain"
            actions={
              providers?.active ? (
                <Pill value={`${providers.active.provider} · ${providers.active.model}`} tone="info" />
              ) : (
                <Pill value="NONE SELECTED" tone="neutral" />
              )
            }
          >
            {providers ? (
              <>
                <KeyValue
                  rows={[
                    [
                      "Runtime status",
                      providers.active_runtime.configured
                        ? `${providers.active_runtime.active?.provider_label ?? ""} / ${providers.active_runtime.active?.model ?? ""}`
                        : "No active model; AI features report not configured.",
                    ],
                    ["Environment override", providers.env_override.note],
                  ]}
                />
                {providers.active && (
                  <div className="form-actions">
                    <Button
                      variant="secondary"
                      icon="close"
                      onClick={() =>
                        void providerAction("active", { clear: true }).catch(() => undefined)
                      }
                    >
                      Clear active model
                    </Button>
                  </div>
                )}
              </>
            ) : (
              <p className="muted">
                {providersBusy ? "Loading provider settings…" : "No provider settings loaded."}
              </p>
            )}
          </Card>

          {providers ? (
            <div className="provider-stack">
              {providers.providers.map((provider) => (
                <ProviderCard
                  key={provider.id}
                  provider={provider}
                  isActiveProvider={providers.active?.provider === provider.id}
                  activeModel={providers.active?.provider === provider.id ? providers.active.model : null}
                  onSave={(body) => providerAction("providers/save", { provider: provider.id, ...body })}
                  onReset={() => providerAction("providers/reset", { provider: provider.id })}
                  onFetchModels={() =>
                    providerAction("providers/models", { provider: provider.id })
                  }
                  onTest={() => testProvider(provider.id)}
                  onActivate={(model) =>
                    providerAction("active", { provider: provider.id, model })
                  }
                />
              ))}
            </div>
          ) : providersBusy ? (
            <Card title="Providers" icon="brain">
              <p className="muted">Loading AI providers…</p>
            </Card>
          ) : null}

          <Card title="Security boundary" subtitle="How admin access and keys are protected" icon="shield">
            <div className="admin-security-grid">
              <ul className="check-list">
                <li>{status?.security.passcode_storage}</li>
                <li>{status?.security.passkey_storage}</li>
                <li>{status?.security.sessions}</li>
                <li>
                  Passkeys are bound to <span className="mono">{status?.webauthn.rp_id}</span> on
                  this port; they do not work on another hostname or port.
                </li>
              </ul>
              <ul className="check-list">
                <li>{providers?.security.at_rest ?? "API keys stay in the local state directory."}</li>
                {providers?.security.key_protection && (
                  <li>
                    Stored API keys: {providers.security.key_protection.keys_encrypted}/
                    {providers.security.key_protection.keys_total} encrypted at rest
                    {providers.security.key_protection.scheme !== "none"
                      ? ` (${providers.security.key_protection.scheme})`
                      : ""}
                    {providers.security.key_protection.legacy_plaintext_keys > 0
                      ? "; run cairn admin protect-keys to encrypt legacy plaintext keys."
                      : "."}
                  </li>
                )}
                <li>{providers?.security.api_keys_returned === false ? "The API never returns a stored key; only a masked hint is shown." : ""}</li>
                <li>{providers?.security.override_note ?? ""}</li>
                <li>
                  AI stays advisory. No model, key, or provider changes any safety rule, verdict,
                  approval token, or write path.
                </li>
              </ul>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}

function AdminPasskeyCard({
  status,
  label,
  setLabel,
  busy,
  error,
  notice,
  onRegister,
  onRemove,
}: {
  status: AdminStatus | null;
  label: string;
  setLabel: (value: string) => void;
  busy: boolean;
  error: string | null;
  notice: string | null;
  onRegister: () => void;
  onRemove: (id: string) => void;
}) {
  const passkeys: AdminPasskey[] = status?.passkeys ?? [];
  const canRegister = status?.webauthn.available === true;
  return (
    <Card
      title="PC passkey"
      subtitle="Register this PC's platform authenticator for one-step admin sign-in"
      icon="shield"
      actions={
        <Pill
          value={passkeys.length > 0 ? `${passkeys.length} REGISTERED` : "NOT REGISTERED"}
          tone={passkeys.length > 0 ? "good" : "neutral"}
        />
      }
    >
      {error && <ErrorBox message={error} />}
      {notice && (
        <div className="admin-banner admin-banner-good" role="status">
          <Icon name="check" size={16} />
          <span>{notice}</span>
        </div>
      )}
      <div className="admin-passkey-grid">
        <div>
          {passkeys.length === 0 ? (
            <EmptyState
              icon="shield"
              title="No passkey yet"
              text="Register this PC to sign in to the admin page with Windows Hello, Touch ID, or your screen lock."
            />
          ) : (
            <div className="admin-passkey-rows">
              {passkeys.map((item) => (
                <div className="admin-passkey-row" key={item.id}>
                  <div>
                    <strong>{item.label}</strong>
                    <div className="muted admin-small">
                      Added {formatWhen(item.created_at)} · Last used {formatWhen(item.last_used_at)}
                      {item.transports.length > 0 ? ` · ${item.transports.join(", ")}` : ""}
                    </div>
                  </div>
                  <Button variant="ghost" icon="close" onClick={() => onRemove(item.id)}>
                    Remove
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
        <div className="admin-passkey-register">
          <Field label="Passkey label" hint="For example: Work laptop (Windows Hello)">
            <input
              className="input"
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              placeholder="PC passkey"
              maxLength={80}
            />
          </Field>
          <Button
            icon="shield"
            loading={busy}
            disabled={!canRegister}
            onClick={onRegister}
          >
            Register this PC&apos;s passkey
          </Button>
          {!canRegister && (
            <p className="muted admin-small">
              Open the workbench from{" "}
              <span className="mono">{status?.webauthn.localhost_url ?? "http://localhost/"}</span>{" "}
              to register and use a passkey.
            </p>
          )}
        </div>
      </div>
    </Card>
  );
}

type ModelFilter = "all" | "free" | "chat" | "free-chat";

function ProviderCard({
  provider,
  isActiveProvider,
  activeModel,
  onSave,
  onReset,
  onFetchModels,
  onTest,
  onActivate,
}: {
  provider: AiProviderView;
  isActiveProvider: boolean;
  activeModel: string | null;
  onSave: (body: Record<string, unknown>) => Promise<AiProvidersPayload>;
  onReset: () => Promise<AiProvidersPayload>;
  onFetchModels: () => Promise<AiProvidersPayload>;
  onTest: () => Promise<AiProviderTestResult>;
  onActivate: (model: string) => Promise<AiProvidersPayload>;
}) {
  const [apiKey, setApiKey] = useState("");
  const [baseUrl, setBaseUrl] = useState(provider.base_url_overridden ? provider.base_url ?? "" : "");
  const [baseDirty, setBaseDirty] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState<"save" | "models" | "test" | "reset" | "activate" | null>(
    null,
  );
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ModelFilter>("all");

  useEffect(() => {
    setBaseUrl(provider.base_url_overridden ? provider.base_url ?? "" : "");
    setBaseDirty(false);
  }, [provider.base_url, provider.base_url_overridden]);

  const models = provider.models.items;
  const counts = provider.models.counts;
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return models.filter((model) => {
      if (filter === "free" && !model.free) return false;
      if (filter === "chat" && !model.chat_capable) return false;
      if (filter === "free-chat" && !(model.free && model.chat_capable)) return false;
      if (!needle) return true;
      return (
        model.id.toLowerCase().includes(needle) ||
        model.owned_by.toLowerCase().includes(needle) ||
        model.model_type.toLowerCase().includes(needle)
      );
    });
  }, [models, query, filter]);

  const freeProvider = counts.free > 0 || provider.id === "nvidia";

  async function save() {
    setBusy("save");
    setError(null);
    setNotice(null);
    try {
      const body: Record<string, unknown> = {};
      if (apiKey.trim()) body.api_key = apiKey.trim();
      if (baseDirty) {
        if (baseUrl.trim()) body.base_url = baseUrl.trim();
        else if (provider.requires_base_url) {
          throw new Error(`${provider.label} requires a base URL.`);
        } else body.clear_base_url = true;
      }
      if (Object.keys(body).length === 0) {
        throw new Error("Enter an API key or change the base URL first.");
      }
      if (provider.requires_base_url && !provider.base_url_overridden && !baseUrl.trim() && !provider.base_url) {
        throw new Error(`${provider.label} requires a base URL.`);
      }
      await onSave(body);
      setApiKey("");
      setBaseDirty(false);
      setNotice("Saved.");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function clearKey() {
    setBusy("save");
    setError(null);
    setNotice(null);
    try {
      await onSave({ clear_key: true });
      setApiKey("");
      setNotice("Stored API key cleared.");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function reset() {
    setBusy("reset");
    setError(null);
    setNotice(null);
    try {
      await onReset();
      setApiKey("");
      setNotice("Provider settings reset.");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function fetchModels() {
    setBusy("models");
    setError(null);
    setNotice(null);
    try {
      await onFetchModels();
      setNotice("Model list refreshed from the provider.");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function testConnection() {
    setBusy("test");
    setError(null);
    setNotice(null);
    try {
      const result = await onTest();
      const reply = result.reply ? ` Reply: “${result.reply}”.` : "";
      setNotice(
        `Connection test passed for ${result.model}.${reply} Result level ${result.verification_level}; model output stays advisory.`,
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  async function activate(model: string) {
    setBusy("activate");
    setError(null);
    setNotice(null);
    try {
      await onActivate(model);
      setNotice(`Active model set to ${model}.`);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  const placeholderBase = provider.requires_base_url
    ? "https://your-endpoint.example/v1"
    : provider.default_base_url ?? "https://…";

  return (
    <Card
      className="provider-card"
      title={
        <span className="provider-title">
          <Icon name="brain" size={17} />
          {provider.label}
        </span>
      }
      subtitle={provider.description}
      actions={
        <div className="provider-badges">
          {isActiveProvider && <Pill value="ACTIVE PROVIDER" tone="good" />}
          {provider.api_key_set && <Pill value="KEY STORED" tone="info" />}
          {provider.env_key_detected && <Pill value="ENV KEY FOUND" tone="info" />}
          {freeProvider && <Pill value="FREE TIER" tone="good" />}
        </div>
      }
    >
      {error && <ErrorBox message={error} />}
      {provider.api_key_looks_like_url && (
        <div className="admin-banner admin-banner-warn" role="status">
          <Icon name="alert" size={16} />
          <span>
            The stored API key looks like a URL. Replace it with the provider API key and put
            the endpoint URL in Base URL.
          </span>
        </div>
      )}
      {notice && (
        <div className="admin-banner admin-banner-good" role="status">
          <Icon name="check" size={16} />
          <span>{notice}</span>
        </div>
      )}

      <div className="provider-meta">
        <div>
          <strong>Free tier:</strong> {provider.free_policy}{" "}
          <span className="muted">Source: {provider.free_source}.</span>
        </div>
        {provider.signup_url && (
          <a className="admin-link" href={provider.signup_url} target="_blank" rel="noreferrer">
            Get an API key ↗
          </a>
        )}
      </div>

      <div className="provider-credentials">
        <Field
          label="API key"
          hint={
            provider.api_key_set
              ? `Stored hint ${provider.api_key_hint ?? "••••"} · paste a new key to replace it`
              : provider.env_key_detected
                ? `No stored key; ${provider.api_key_env ?? "environment"} is detected and used as fallback`
                : "Paste the provider API key, not the endpoint URL. Stored locally, never returned."
          }
        >
          <div className="admin-key-row">
            <input
              className="input mono"
              type={showKey ? "text" : "password"}
              autoComplete="off"
              spellCheck={false}
              value={apiKey}
              onChange={(event) => setApiKey(event.target.value)}
              placeholder={provider.api_key_set ? "•••••••• (unchanged)" : "Paste the provider API key"}
              aria-label={`${provider.label} API key`}
            />
            <Button variant="ghost" onClick={() => setShowKey((value) => !value)}>
              {showKey ? "Hide" : "Show"}
            </Button>
          </div>
        </Field>
        <Field
          label="Base URL"
          hint={
            provider.requires_base_url
              ? "Required for a custom endpoint. HTTPS unless it is loopback."
              : `Leave empty for the default ${placeholderBase}`
          }
        >
          <input
            className="input mono"
            value={baseUrl}
            onChange={(event) => {
              setBaseUrl(event.target.value);
              setBaseDirty(true);
            }}
            placeholder={placeholderBase}
            spellCheck={false}
            aria-label={`${provider.label} base URL`}
          />
        </Field>
      </div>

      <div className="form-actions provider-actions">
        <Button icon="check" loading={busy === "save"} disabled={busy !== null} onClick={() => void save()}>
          Save credentials
        </Button>
        <Button
          variant="secondary"
          icon="refresh"
          loading={busy === "models"}
          disabled={busy !== null}
          onClick={() => void fetchModels()}
        >
          Fetch models
        </Button>
        <Button
          variant="secondary"
          icon="shield"
          loading={busy === "test"}
          disabled={busy !== null || !provider.configured}
          onClick={() => void testConnection()}
        >
          Test connection
        </Button>
        {provider.api_key_set && (
          <Button
            variant="secondary"
            icon="close"
            disabled={busy !== null}
            onClick={() => void clearKey()}
          >
            Clear stored key
          </Button>
        )}
        <Button
          variant="ghost"
          icon="rollback"
          loading={busy === "reset"}
          disabled={busy !== null && busy !== "reset"}
          onClick={() => void reset()}
        >
          Reset provider
        </Button>
      </div>

      <div className="model-panel">
        <div className="model-head">
          <div>
            <h4>Models</h4>
            <p className="muted admin-small">
              {counts.total > 0
                ? `${counts.total} models · ${counts.free} free · ${counts.chat_capable} chat-capable · fetched ${formatWhen(provider.models.fetched_at)}`
                : "No model list fetched yet. Fetch models to see every model and which ones are free."}
            </p>
          </div>
          {counts.total > 0 && (
            <div className="model-filters" role="group" aria-label="Model filters">
              {(
                [
                  ["all", `All ${counts.total}`],
                  ["free", `Free ${counts.free}`],
                  ["chat", `Chat ${counts.chat_capable}`],
                  ["free-chat", `Free chat ${counts.free_chat_capable}`],
                ] as Array<[ModelFilter, string]>
              ).map(([value, text]) => (
                <button
                  key={value}
                  type="button"
                  className={`model-filter${filter === value ? " active" : ""}`}
                  onClick={() => setFilter(value)}
                >
                  {text}
                </button>
              ))}
            </div>
          )}
        </div>

        {counts.total > 0 && (
          <div className="model-search-row">
            <div className="model-search">
              <Icon name="search" size={15} />
              <input
                className="input"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search model id, owner, or type"
                aria-label={`Search ${provider.label} models`}
              />
            </div>
            <span className="muted admin-small">
              Showing {visible.length} of {counts.total}
            </span>
          </div>
        )}

        {counts.total === 0 ? (
          <EmptyState
            icon="brain"
            title="Model list not fetched"
            text={
              provider.configured
                ? "Click Fetch models to load the provider's full catalog and its free models."
                : "Save credentials first, then fetch the model list."
            }
          />
        ) : visible.length === 0 ? (
          <EmptyState icon="search" title="No matching models" text="Clear the search or choose another filter." />
        ) : (
          <div className="model-list" role="list">
            {visible.map((model) => (
              <ModelRow
                key={model.id}
                model={model}
                active={activeModel === model.id}
                disabled={busy !== null || !provider.configured}
                onActivate={() => void activate(model.id)}
              />
            ))}
          </div>
        )}
        {counts.total > 0 && !provider.configured && (
          <p className="muted admin-small">
            Save an API key for {provider.label} before activating one of its models.
          </p>
        )}
      </div>
    </Card>
  );
}

function ModelRow({
  model,
  active,
  disabled,
  onActivate,
}: {
  model: AiModelItem;
  active: boolean;
  disabled: boolean;
  onActivate: () => void;
}) {
  const context = formatContext(model.context_window);
  return (
    <div className={`model-row${active ? " active" : ""}`} role="listitem">
      <div className="model-row-main">
        <span className="model-id mono">{model.id}</span>
        <div className="model-tags">
          {model.free && <span className="tag tag-free">FREE</span>}
          {model.chat_capable ? (
            <span className="tag tag-chat">CHAT</span>
          ) : (
            <span className="tag tag-muted">NOT CHAT</span>
          )}
          {model.supports_tools && <span className="tag tag-tools">TOOLS</span>}
          {model.supports_thinking && <span className="tag tag-muted">THINKING</span>}
          {model.supports_structured_output && <span className="tag tag-muted">JSON</span>}
          {context && <span className="tag tag-muted">{context}</span>}
        </div>
      </div>
      <div className="model-row-side">
        {model.owned_by && <span className="muted admin-small model-owner">{model.owned_by}</span>}
        <Button
          variant={active ? "primary" : "secondary"}
          icon={active ? "check" : "play"}
          disabled={disabled || active}
          onClick={onActivate}
        >
          {active ? "Active" : "Use"}
        </Button>
      </div>
    </div>
  );
}
