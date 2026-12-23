import type { ButtonHTMLAttributes, ReactNode } from "react";
import { Icon, type IconName } from "./icons";
import type { Artifact } from "./types";

export type Tone = "good" | "bad" | "warn" | "info" | "neutral";

export function toneFor(state: string): Tone {
  const value = state.toUpperCase();
  if (["TRUE", "PASS", "SUCCEEDED", "OK", "READY", "CLEARED"].includes(value)) return "good";
  if (["FALSE", "FAIL", "FAILED", "REFUSED", "BLOCKED"].includes(value)) return "bad";
  if (["UNKNOWN", "CANCELLED", "INTERRUPTED", "WARN"].includes(value)) return "warn";
  if (["SIMULATED", "RUNNING", "QUEUED", "INFO"].includes(value)) return "info";
  return "neutral";
}

export function safeText(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function formatTime(value: string | null | undefined): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function Pill({
  value,
  tone,
  dot = true,
}: {
  value: string;
  tone?: Tone;
  dot?: boolean;
}) {
  const resolved = tone ?? toneFor(value);
  return (
    <span className={`pill pill-${resolved}`}>
      {dot && <span className="pill-dot" />}
      {value}
    </span>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner-wrap" role="status">
      <span className="spinner" />
      {label && <span>{label}</span>}
    </span>
  );
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  loading?: boolean;
  icon?: IconName;
}

export function Button({
  variant = "primary",
  loading = false,
  icon,
  children,
  className,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={`btn btn-${variant}${className ? ` ${className}` : ""}`}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? <span className="spinner spinner-small" /> : icon ? <Icon name={icon} size={16} /> : null}
      <span>{children}</span>
    </button>
  );
}

export function Card({
  title,
  subtitle,
  icon,
  actions,
  children,
  className,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  icon?: IconName;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card${className ? ` ${className}` : ""}`}>
      {(title || actions) && (
        <div className="card-head">
          <div className="card-title-wrap">
            {icon && (
              <span className="card-icon">
                <Icon name={icon} size={17} />
              </span>
            )}
            <div>
              {title && <h2 className="card-title">{title}</h2>}
              {subtitle && <p className="card-subtitle">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="page-head">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        {description && <p className="lede">{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Field({
  label,
  hint,
  required,
  children,
  className,
}: {
  label: string;
  hint?: string;
  required?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={`field${className ? ` ${className}` : ""}`}>
      <span className="field-label">
        {label}
        {required && <span className="required">*</span>}
      </span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function ArtifactSelect({
  label,
  kind,
  value,
  onChange,
  artifacts,
  hint,
  optional = true,
}: {
  label: string;
  kind: string;
  value: string;
  onChange: (value: string) => void;
  artifacts: Artifact[];
  hint?: string;
  optional?: boolean;
}) {
  const matching = artifacts.filter((item) => item.kind === kind);
  const unknownValue = value && !matching.some((item) => item.id === value);
  return (
    <Field label={label} hint={hint}>
      <select className="input" value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">{optional ? "not set" : "choose an artifact…"}</option>
        {matching.map((item) => (
          <option key={item.id} value={item.id}>
            {item.name} · {item.id.slice(0, 12)}…
          </option>
        ))}
        {unknownValue && <option value={value}>{value}</option>}
      </select>
    </Field>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="error-box" role="alert">
      <span className="error-icon">
        <Icon name="alert" size={17} />
      </span>
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  icon = "spark",
  title,
  text,
}: {
  icon?: IconName;
  title: string;
  text: string;
}) {
  return (
    <div className="empty-state">
      <span className="empty-icon">
        <Icon name={icon} size={22} />
      </span>
      <strong>{title}</strong>
      <p>{text}</p>
    </div>
  );
}

export function KeyValue({ rows }: { rows: Array<[string, ReactNode]> }) {
  return (
    <dl className="kv">
      {rows.map(([key, value]) => (
        <div className="kv-row" key={key}>
          <dt>{key}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function StepList({
  steps,
}: {
  steps: Array<{ name: string; state: string; detail?: string; meta?: string }>;
}) {
  return (
    <div className="step-list">
      {steps.map((step, index) => (
        <div className="step-row" key={`${step.name}-${index}`}>
          <div className="step-main">
            <span className="step-name">{step.name}</span>
            {step.meta && <span className="step-meta">{step.meta}</span>}
          </div>
          <Pill value={step.state} />
          {step.detail && <span className="step-detail">{step.detail}</span>}
        </div>
      ))}
    </div>
  );
}

export function ProgressBar({ value }: { value: number }) {
  const bounded = Math.max(0, Math.min(100, value));
  return (
    <div
      className="progress"
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={bounded}
    >
      <span style={{ width: `${bounded}%` }} />
    </div>
  );
}

export function CodeBlock({ value, maxHeight }: { value: unknown; maxHeight?: number }) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre className="code-block" style={maxHeight ? { maxHeight } : undefined}>
      {text}
    </pre>
  );
}
