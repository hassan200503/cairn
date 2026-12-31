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
  session_artifact?: Artifact;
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

export interface ExecutionResultMeta {
  simulated?: boolean;
  mode?: string;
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

export interface Artifact {
  id: string;
  name: string;
  kind: string;
  size: number;
  sha256: string;
  created_at: string;
  url: string;
}

export interface ArtifactListResult {
  artifacts?: Artifact[];
  max_bytes?: number;
  error?: string;
}

export interface PolicyInfo {
  enabled: boolean;
  default: string;
  env_var: string;
  confirmation_phrase: string;
  gate: string;
  support_note: string;
}

export interface PolicyResult {
  real_execution?: PolicyInfo;
}

export interface DeviceEntry {
  id: string;
  serial_sha256: string | null;
  state: string;
  transport: string;
  platform?: string;
}

export interface SamsungDetection {
  configured?: boolean;
  available?: boolean;
  detected?: boolean;
  version?: string | null;
  detail?: string;
}

export interface DeviceListResult {
  simulated?: boolean;
  ok?: boolean;
  detail?: string;
  devices?: DeviceEntry[];
  raw_serials_returned?: boolean;
  samsung?: SamsungDetection;
  error?: string;
}

export interface FlashAutoProfile {
  schema_version?: number;
  enabled: boolean;
  platform: string;
  operation: string;
  heimdall: string;
  plan: string;
  pit: string;
  device_model: string;
  device_binary_floor: number;
  token: string;
  key: string;
  updated_at?: string | null;
}

export interface FlashPreflightCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface RemedyInfo {
  code: string;
  title: string;
  summary?: string;
  steps?: string[];
  citations?: string[];
  retryable?: boolean;
  automatic?: boolean;
  route?: string;
}

export interface ResolutionInfo {
  kind?: string;
  tool?: string;
  title?: string;
  steps?: string[];
  citations?: string[];
  retryable?: boolean;
  automatic?: boolean;
  remedy?: RemedyInfo | null;
}

export interface MindSnapshot {
  goal?: string;
  phase?: string;
  mode?: string;
  attempt?: number;
  step?: number;
  progress?: number;
  verdict?: string;
  confidence?: number;
  model?: string | null;
  observations?: string[];
  reflections?: string[];
  hypotheses?: string[];
  blockers?: Array<Record<string, unknown>>;
  active_blocker?: Record<string, unknown> | null;
  next_action?: ResolutionInfo | null;
  exhausted_tools?: string[];
  self_model?: Record<string, unknown>;
  advisory_only?: boolean;
  verification_level?: string;
}

export interface FlashAutoPreflight {
  simulation_ready?: boolean;
  required_tool?: string;
  real_ready?: boolean;
  operation?: string;
  platform?: string;
  plan_model?: string | null;
  pda_version?: string | null;
  csc_version?: string | null;
  plan_wipe?: boolean | null;
  plan_sha256?: string | null;
  pit_sha256?: string | null;
  heimdall_version?: string | null;
  consent_sentence?: string | null;
  approval_state?: string;
  approval_reasons?: string[];
  checks?: FlashPreflightCheck[];
  blocking?: string[];
  capability_blocker?: RemedyInfo | null;
  remedy?: RemedyInfo | null;
  policy_enabled?: boolean;
  confirmation_phrase?: string;
}

export interface FlashAutoResult {
  configured?: boolean;
  profile?: FlashAutoProfile | null;
  policy?: PolicyInfo;
  preflight?: FlashAutoPreflight | null;
  error?: string;
}

export interface SamsungPitResult {
  digest?: string;
  entry_count?: number;
  partitions?: Array<{
    name: string;
    identifier: number;
    block_offset: number;
    block_count: number;
    flash_filename: string;
  }>;
  error?: string;
}

export interface SamsungInspectResult {
  model?: string | null;
  pda_version?: string | null;
  csc_version?: string | null;
  binary_version?: number | null;
  wipe?: boolean;
  files?: Array<{
    role: string;
    path: string;
    sha256: string;
    integrity: string;
    members: Array<{
      name: string;
      size: number;
      md5: string | null;
      sha256: string;
      compressed: boolean;
    }>;
  }>;
  error?: string;
}

export interface SamsungPlanResult {
  plan_sha256?: string;
  model?: string | null;
  pda_version?: string | null;
  csc_version?: string | null;
  binary_version?: number | null;
  wipe?: boolean;
  heimdall_version?: string;
  pit_sha256?: string;
  entry_count?: number;
  entries?: Array<{
    partition: string;
    sha256: string;
    size: number;
    from_role: string;
    member_name: string;
  }>;
  skipped?: Array<{ role: string; member_name: string; reason: string }>;
  consent_sentence?: string | null;
  plan?: string;
  plan_artifact?: Artifact;
  transfer_analysis?: SamsungTransferAnalysis;
  next_session?: SamsungNextSession;
  error?: string;
}

export interface SamsungRescueCandidate {
  strategy: string;
  title: string;
  summary: string;
  route: string;
  state: string;
  reasons: string[];
  steps: string[];
  citations: string[];
  requires_host_write: boolean;
  buildable: boolean;
  evidence_status: string;
}

export interface SamsungRescueResult {
  kind?: string;
  schema_version?: number;
  model?: string | null;
  pda_version?: string | null;
  recommended?: string | null;
  selected_strategy?: string;
  next_action?: SamsungRescueCandidate | null;
  candidates?: SamsungRescueCandidate[];
  blockers?: string[];
  notes?: string[];
  outcome_notes?: string[];
  plan_sha256?: string | null;
  wipe?: boolean;
  consent_sentence?: string | null;
  sparse_image?: {
    path: string;
    file_size: number;
    sha256: string;
    block_size: number;
    total_blocks: number;
    total_chunks: number;
    expanded_size: number;
    data_chunks: number;
    fill_chunks: number;
    dont_care_chunks: number;
  } | null;
  plan?: string;
  plan_artifact?: Artifact;
  error?: string;
}

export interface SamsungTransferEntry {
  partition: string;
  size: number;
  sequences: number;
  route: string;
  reason: string;
  citations: string[];
}

export interface SamsungTransferAnalysis {
  entries: SamsungTransferEntry[];
  flashable: string[];
  unflashable: SamsungTransferEntry[];
  total_sequences: number;
}

export interface SamsungNextSession {
  flash_now: string[];
  deferred_flashable: string[];
  unflashable: SamsungTransferEntry[];
  already_flashed: string[];
  next_already_flashed: string[];
}

export interface SamsungBudgetResult {
  plan_sha256?: string;
  already_flashed?: string[];
  entries?: SamsungTransferEntry[];
  flashable?: string[];
  unflashable?: SamsungTransferEntry[];
  total_sequences?: number;
  next_session?: SamsungNextSession;
  error?: string;
}

export interface SamsungApprovalResult {
  key_id?: string;
  bytes?: number;
  key?: string;
  key_artifact?: Artifact;
  token?: string;
  token_artifact?: Artifact;
  token_sha256?: string;
  binding_sha256?: string;
  plan_sha256?: string;
  pit_sha256?: string;
  device_model?: string;
  device_binary_floor?: number;
  wipe?: boolean;
  state?: string;
  reasons?: string[];
  mismatches?: string[];
  warnings?: string[];
  error?: string;
}

export interface AdvisorStatus {
  configured: boolean;
  provider: string;
  model: string | null;
  endpoint: string | null;
  api_key_set: boolean;
  env_vars: string[];
  guidance: string;
  advisory_only: boolean;
  tool_access: boolean;
  read_only_tools?: boolean;
  read_only_tool_names?: string[];
  influences_write_path: boolean;
  boundary: string;
}

export interface AdvisorToolUse {
  name: string;
  status: number;
}

export interface AdvisorAnswer {
  mode: "model" | "deterministic";
  advisory_only: boolean;
  tool_access: boolean;
  tool_access_scope?: "none" | "read-only";
  read_only_tools?: boolean;
  tools_used?: AdvisorToolUse[];
  influences_write_path: boolean;
  boundary: string;
  model: string | null;
  fallback_reason: string | null;
  summary: string;
  observations: string[];
  recommended_checks: string[];
  questions_for_operator: string[];
  citations: string[];
}

export interface ExplainEntryResult {
  id?: string;
  kind?: string;
  title?: string;
  plain?: string;
  blocks?: string;
  next_action?: string;
  override?: string;
  sources?: string[];
}

export interface ExplainResult {
  entry?: ExplainEntryResult;
  entries?: ExplainEntryResult[];
  count?: number;
  error?: string;
}

export interface AdminPasskey {
  id: string;
  label: string;
  alg: number | null;
  created_at: string | null;
  last_used_at: string | null;
  transports: string[];
}

export interface AdminWebAuthnInfo {
  available: boolean;
  rp_id: string;
  origin: string;
  localhost_url: string;
  host_ok: boolean;
}

export interface AdminActiveRuntime {
  configured: boolean;
  active: { provider: string; provider_label: string; model: string } | null;
  env_override?: AdminEnvOverride;
  settings_error?: string | null;
}

export interface AdminEnvOverride {
  agent_env: boolean;
  advisor_env: boolean;
  note: string;
}

export interface AdminStatus {
  authenticated: boolean;
  expires_in_s: number | null;
  passcode_configured: boolean;
  passkeys: AdminPasskey[];
  webauthn: AdminWebAuthnInfo;
  active_ai?: AdminActiveRuntime;
  security: AdminSecurity;
}

export interface AiKeyProtection {
  available: boolean;
  scheme: string;
  new_key_scheme: string;
  keys_total: number;
  keys_encrypted: number;
  legacy_plaintext_keys: number;
  at_rest: string;
}

export interface AdminSecurity {
  passcode_storage?: string;
  passkey_storage?: string;
  sessions?: string;
  api_keys_returned?: boolean;
  at_rest?: string;
  key_protection?: AiKeyProtection;
  override_note?: string;
  [key: string]: string | boolean | AiKeyProtection | undefined;
}

export interface AiModelItem {
  id: string;
  owned_by: string;
  free: boolean;
  free_note: string;
  chat_capable: boolean;
  context_window: number | null;
  model_type: string;
  supports_tools: boolean;
  supports_thinking: boolean;
  supports_structured_output: boolean;
  supported_endpoints: string[];
}

export interface AiModelCounts {
  total: number;
  free: number;
  chat_capable: number;
  free_chat_capable: number;
}

export interface AiProviderView {
  id: string;
  label: string;
  kind: string;
  description: string;
  default_base_url: string | null;
  base_url: string | null;
  base_url_overridden: boolean;
  api_key_env: string | null;
  signup_url: string;
  free_policy: string;
  free_source: string;
  requires_base_url: boolean;
  api_key_set: boolean;
  api_key_hint: string | null;
  api_key_looks_like_url?: boolean;
  env_key_detected: boolean;
  configured: boolean;
  updated_at: string | null;
  models: {
    fetched_at: string | null;
    items: AiModelItem[];
    counts: AiModelCounts;
  };
  active_model: string | null;
}

export interface AiProvidersPayload {
  providers: AiProviderView[];
  active: { provider: string; model: string } | null;
  security: AdminSecurity;
  env_override: AdminEnvOverride;
  active_runtime: AdminActiveRuntime;
}

export interface AiProviderTestResult {
  ok: boolean;
  provider: string;
  model: string;
  reply: string;
  verification_level: string;
  advisory_only: boolean;
}

export interface SamsungExecuteResult {
  simulated?: boolean;
  mode?: string;
  verification_level?: string;
  ok?: boolean;
  flashed?: string[];
  journal_path?: string;
  duration_s?: number;
  output?: string;
  plan_sha256?: string;
  error?: string;
}
