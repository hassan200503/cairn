import type {
  AdminStatus,
  Artifact,
  ArtifactListResult,
  Job,
  JobStreamEvent,
  PolicyInfo,
  PolicyResult,
} from "./types";

function token(): string {
  return document.querySelector<HTMLMetaElement>('meta[name="cairn-token"]')?.content ?? "";
}

export class ApiError extends Error {
  readonly status: number;
  readonly payload: unknown;

  constructor(message: string, status = 0, payload: unknown = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

function errorMessage(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null && "error" in data) {
    const value = (data as { error?: unknown }).error;
    if (typeof value === "string" && value) return value;
  }
  if (status === 0) return "The local server is unreachable.";
  return `Request failed with status ${status}.`;
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ApiError(`The server returned a non-JSON response (${response.status}).`, response.status);
  }
}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch (error) {
    throw new ApiError(error instanceof Error ? error.message : "Network error");
  }
  const data = await readJson(response);
  if (!response.ok) {
    throw new ApiError(errorMessage(data, response.status), response.status, data);
  }
  return data as T;
}

export function apiPost<T>(name: string, body: Record<string, unknown> = {}): Promise<T> {
  return request<T>(`/api/${name}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Cairn-Token": token(),
    },
    body: JSON.stringify(body),
  });
}

export function apiGet<T>(path: string): Promise<T> {
  return request<T>(path, {
    method: "GET",
    headers: { "X-Cairn-Token": token() },
  });
}

export async function streamJob(
  id: string,
  onEvent: (event: JobStreamEvent) => void,
  signal: AbortSignal,
): Promise<void> {
  let response: Response;
  try {
    response = await fetch(`/api/jobs/${encodeURIComponent(id)}/events?after=0`, {
      headers: { "X-Cairn-Token": token() },
      signal,
    });
  } catch (error) {
    if (signal.aborted) return;
    throw new ApiError(error instanceof Error ? error.message : "Network error");
  }
  if (!response.ok) {
    const data = await readJson(response);
    throw new ApiError(errorMessage(data, response.status), response.status, data);
  }
  const reader = response.body?.getReader();
  if (!reader) return;
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let boundary = buffer.indexOf("\n\n");
    while (boundary >= 0) {
      const frame = buffer.slice(0, boundary);
      buffer = buffer.slice(boundary + 2);
      let event = "message";
      let data = "";
      for (const line of frame.split("\n")) {
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) data += line.slice(5).trim();
      }
      if (data) {
        try {
          onEvent({ kind: event, data: JSON.parse(data) as Record<string, unknown> });
        } catch {
          onEvent({ kind: event, data: { raw: data } });
        }
      }
      boundary = buffer.indexOf("\n\n");
    }
  }
}

export async function fetchJob(id: string): Promise<Job> {
  const data = await apiGet<{ job?: Job }>(`/api/jobs/${encodeURIComponent(id)}`);
  if (!data.job) throw new ApiError("The job was not found.", 404);
  return data.job;
}

export async function listArtifacts(): Promise<ArtifactListResult> {
  return apiGet<ArtifactListResult>("/api/artifacts?limit=200");
}

export async function uploadArtifact(kind: string, name: string, file: File): Promise<Artifact> {
  let response: Response;
  try {
    response = await fetch(
      `/api/artifacts?kind=${encodeURIComponent(kind)}&name=${encodeURIComponent(name)}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Cairn-Token": token(),
        },
        body: file,
      },
    );
  } catch (error) {
    throw new ApiError(error instanceof Error ? error.message : "Network error");
  }
  const data = await readJson(response);
  if (!response.ok) {
    throw new ApiError(errorMessage(data, response.status), response.status, data);
  }
  const uploaded = (data as { artifact?: Artifact }).artifact;
  if (!uploaded) throw new ApiError("The upload response did not include an artifact.");
  return uploaded;
}

export async function deleteArtifact(id: string): Promise<void> {
  await apiPost(`artifacts/${encodeURIComponent(id)}/delete`, {});
}

export async function fetchPolicy(): Promise<PolicyInfo> {
  const data = await apiPost<PolicyResult>("policy");
  return (
    data.real_execution ?? {
      enabled: false,
      default: "disabled",
      env_var: "CAIRN_ENABLE_REAL_EXECUTION",
      confirmation_phrase: "I ACCEPT A REAL DEVICE WRITE",
      gate: "ADR-032",
      support_note: "",
    }
  );
}

// ---------------------------------------------------------------- admin API

const ADMIN_SESSION_KEY = "cairn.admin.session";

export function getAdminSession(): string {
  try {
    return window.sessionStorage.getItem(ADMIN_SESSION_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setAdminSession(value: string | null): void {
  try {
    if (value) window.sessionStorage.setItem(ADMIN_SESSION_KEY, value);
    else window.sessionStorage.removeItem(ADMIN_SESSION_KEY);
  } catch {
    // Storage can be disabled; the in-memory state still drives this page.
  }
}

function adminHeaders(includeJson: boolean): Record<string, string> {
  const headers: Record<string, string> = { "X-Cairn-Token": token() };
  const session = getAdminSession();
  if (session) headers["X-Cairn-Admin"] = session;
  if (includeJson) headers["Content-Type"] = "application/json";
  return headers;
}

export function adminGetStatus(): Promise<AdminStatus> {
  return request<AdminStatus>("/api/admin/status", {
    method: "GET",
    headers: adminHeaders(false),
  });
}

export function adminPost<T>(action: string, body: Record<string, unknown> = {}): Promise<T> {
  return request<T>(`/api/admin/${action}`, {
    method: "POST",
    headers: adminHeaders(true),
    body: JSON.stringify(body),
  });
}
