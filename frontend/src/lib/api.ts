import type {
  Investigation,
  Incident,
  KnowledgeHit,
  Overview,
  RemediationRequest,
  Runbook,
  ServerProfile,
  ServerRecord,
  TroubleshootingResult,
} from "./types";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

// Demo personas (local mode only — the API ignores these headers in AWS mode,
// where identity comes from Cognito).
export interface Persona {
  user: string;
  label: string;
  roles: string[];
}

export const PERSONAS: Persona[] = [
  { user: "alice.engineer", label: "Alice — migration engineer", roles: [] },
  { user: "bob.approver", label: "Bob — change approver", roles: ["assurance-approvers", "assurance-operators"] },
];

let persona: Persona = PERSONAS[0];
try {
  const saved = localStorage.getItem("ma.persona");
  persona = PERSONAS.find((p) => p.user === saved) ?? PERSONAS[0];
} catch {
  /* storage unavailable */
}

export function getPersona() {
  return persona;
}

export function setPersona(p: Persona) {
  persona = p;
  try {
    localStorage.setItem("ma.persona", p.user);
  } catch {
    /* ignore */
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`/api${path}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      "x-user": persona.user,
      "x-roles": persona.roles.join(","),
      ...(init.headers || {}),
    },
  });
  if (!res.ok) {
    let body: { error?: string; message?: string; detail?: unknown } = {};
    try {
      body = await res.json();
    } catch {
      /* non-JSON error */
    }
    const message = body.message ?? (typeof body.detail === "string" ? body.detail : `Request failed (${res.status})`);
    throw new ApiError(res.status, body.error ?? "error", message);
  }
  return res.json() as Promise<T>;
}

const post = <T>(path: string, body: unknown = {}) => request<T>(path, { method: "POST", body: JSON.stringify(body) });

export const api = {
  overview: () => request<Overview>("/overview"),
  servers: () => request<ServerRecord[]>("/servers"),
  server: (id: string) => request<ServerProfile>(`/servers/${encodeURIComponent(id)}`),
  rerunReadiness: (id: string) => post(`/servers/${encodeURIComponent(id)}/readiness`),
  rerunComparison: (id: string) => post(`/servers/${encodeURIComponent(id)}/comparison`),
  troubleshoot: (id: string, question?: string) => post<TroubleshootingResult>(`/servers/${encodeURIComponent(id)}/troubleshoot`, { question: question || null }),
  confirm: (resultId: string, index: number, note?: string) => post<Incident>(`/troubleshooting/${resultId}/confirm`, { root_cause_index: index, note }),
  startInvestigation: (id: string, question?: string) => post<Investigation>(`/servers/${encodeURIComponent(id)}/investigations`, { question: question || null }),
  investigation: (id: string) => request<Investigation>(`/investigations/${id}`),
  runbooks: () => request<Runbook[]>("/runbooks"),
  remediations: (serverId?: string) => request<RemediationRequest[]>(`/remediations${serverId ? `?server_id=${encodeURIComponent(serverId)}` : ""}`),
  requestRemediation: (body: { server_id: string; runbook_id: string; parameters: Record<string, string>; reason: string; troubleshooting_id?: string }) =>
    post<RemediationRequest>("/remediations", body),
  approve: (id: string, comment?: string) => post<RemediationRequest>(`/remediations/${id}/approve`, { comment }),
  reject: (id: string, comment?: string) => post<RemediationRequest>(`/remediations/${id}/reject`, { comment }),
  execute: (id: string) => post<RemediationRequest>(`/remediations/${id}/execute`),
  incidents: () => request<Incident[]>("/incidents"),
  searchKnowledge: (q: string) => request<KnowledgeHit[]>(`/knowledge/search?q=${encodeURIComponent(q)}`),
  resetDemo: () => post("/demo/reset"),
};
