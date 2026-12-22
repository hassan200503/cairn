export type JobState = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface Job {
  id: string;
  kind: string;
  device_key: string | null;
  state: JobState;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  progress: number;
  message: string;
  result: Record<string, unknown> | null;
  error: string | null;
}

export interface JobEvent {
  seq: number;
  job_id: string;
  at: string;
  kind: string;
  payload: Record<string, unknown>;
}

export interface JobStreamEvent {
  kind: string;
  data: Record<string, unknown>;
}

export interface StatePayload {
  version: string;
  platform: string;
  python: string;
  levels: Record<string, string>;
  boundary: string;
}

export interface DoctorCheck {
  name: string;
  state: string;
  detail: string;
}

export interface DoctorResult {
  simulated?: boolean;
  verdict?: string;
  checks?: DoctorCheck[];
  soak?: {
    attempts: number;
    failures: number;
    max_ms: number;
  };
}

export interface ProbeFact {
  name: string;
  state: string;
  value: unknown;
  detail: string;
  source: string;
}

export interface ProbeResult {
  simulated?: boolean;
  tool_ok?: boolean;
  detail?: string;
  serial_present?: boolean;
  facts?: ProbeFact[];
}

export interface WizardStage {
  stage: string;
  title?: string;
  outcome: string;
  detail: string;
  duration_ms?: number;
}

export interface WizardSafetyRule {
  rule_id?: string;
  state?: string;
  reason?: string;
  overridable?: boolean;
}

export interface WizardSafety {
  verdict?: string;
  can_proceed?: boolean;
  reasons?: string[];
  blocking?: string[];
  rules?: WizardSafetyRule[];
}

export interface WizardResult {
  outcome?: string;
  exit_code?: number;
  stages?: WizardStage[];
  pre_safety?: WizardSafety | null;
  state_path?: string;
  error?: string;
}

export interface DemoWorkspace {
  package: string;
  index: string;
  state: string;
  simulate: string;
  serial: string;
}

export interface AvbResult {
  state?: string;
  reason?: string;
  trusted_key_source?: string;
}

export interface RollbackFinding {
  counter: number;
  state: string;
  reason: string;
}

export interface RollbackResult {
  state?: string;
  findings?: RollbackFinding[];
  rollback_bounds_source?: string;
  simulated?: boolean;
}

export interface VabResult {
  value?: unknown;
  state?: string;
  detail?: string;
}

export interface CatalogDevice {
  product: string;
  fingerprint_sha256: string;
  source: string;
}

export interface CatalogResult {
  devices?: CatalogDevice[];
  packages?: unknown[];
  signature?: string;
  [key: string]: unknown;
}

export interface RecoveryBackupResult {
  vault?: string;
  partition?: string;
  sha256?: string;
  refusal?: string;
}

export interface DrillStep {
  name: string;
  state: string;
  detail: string;
}

export interface RecoveryDrillResult {
  steps?: DrillStep[];
  verdict?: string;
  same_device_restored?: boolean;
  cross_device_refused?: boolean;
}

export interface ExecutionStep {
  number: number;
  action: string;
  partition?: string;
  state?: string;
  detail?: string;
  reason?: string;
}

export interface ExecuteResult {
  executed?: boolean;
  approval?: unknown;
  verdict?: string;
  simulated?: boolean;
  steps?: ExecutionStep[];
  writes?: ExecutionStep[];
  journal_path?: string;
}

export interface JobListResult {
  jobs?: Job[];
}

export interface JobDetailResult {
  job?: Job;
  events?: JobEvent[];
}
