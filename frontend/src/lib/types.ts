export type Severity = "blocker" | "high" | "medium" | "low" | "info";

export interface ServerRecord {
  server_id: string;
  hostname: string;
  environment?: string | null;
  application?: string | null;
  wave?: string | null;
  owner?: string | null;
  os_caption?: string | null;
  stage: string;
  target_instance_id?: string | null;
  mgn_source_server_id?: string | null;
  readiness_score?: number | null;
  readiness_class?: string | null;
  health_status?: string | null;
  open_findings: number;
  updated_at: string;
}

export interface Evidence {
  ref: string;
  source: string;
  path: string;
  observed?: unknown;
  expected?: unknown;
}

export interface Finding {
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
  evidence: Evidence[];
  score_impact: number;
  runbook_ids: string[];
}

export interface Dependency {
  remote: string;
  port: number;
  process?: string | null;
  kind: string;
  hostname?: string | null;
}

export interface ReadinessReport {
  server_id: string;
  assessed_at: string;
  score: number;
  classification: string;
  summary: string;
  findings: Finding[];
  score_breakdown: { rule_id: string; title: string; points: number }[];
  dependencies: Dependency[];
  counts: Record<string, number>;
  engine_version: string;
}

export interface ConfigDiff {
  category: string;
  item: string;
  kind: "missing" | "added" | "changed" | "regressed";
  source_value?: unknown;
  target_value?: unknown;
  expected: boolean;
  note?: string | null;
}

export interface ComparisonReport {
  server_id: string;
  compared_at: string;
  source_collected_at: string;
  target_collected_at: string;
  status: "healthy" | "degraded" | "failed";
  summary: string;
  findings: Finding[];
  diffs: ConfigDiff[];
  checks: Record<string, "pass" | "warn" | "fail">;
  engine_version: string;
}

export interface RootCause {
  title: string;
  explanation: string;
  confidence: number;
  evidence_refs: string[];
  related_incident_ids: string[];
}

export interface RecommendedAction {
  title: string;
  type: "runbook" | "powershell" | "aws_config" | "manual";
  rationale: string;
  runbook_id?: string | null;
  parameters: Record<string, string>;
  command?: string | null;
  risk: string;
  executable: boolean;
  policy_notes: string[];
}

export interface KnowledgeHit {
  incident_id: string;
  title: string;
  score: number;
  content: string;
  root_cause?: string | null;
  resolution?: string | null;
  runbook_ids: string[];
  verified: boolean;
  matched_on: string[];
  source: string;
}

export interface TroubleshootingResult {
  id: string;
  server_id: string;
  created_at: string;
  provider: string;
  question?: string | null;
  summary: string;
  root_causes: RootCause[];
  actions: RecommendedAction[];
  related_incidents: KnowledgeHit[];
  evidence_index: Record<string, string>;
  warnings: string[];
}

export interface AuditEvent {
  at: string;
  actor: string;
  action: string;
  detail?: string | null;
}

export interface RemediationRequest {
  id: string;
  server_id: string;
  runbook_id: string;
  parameters: Record<string, string>;
  reason: string;
  requested_by: string;
  source_troubleshooting_id?: string | null;
  status: "pending_approval" | "approved" | "rejected" | "executing" | "succeeded" | "failed";
  created_at: string;
  approved_by?: string | null;
  command_id?: string | null;
  output?: string | null;
  validation?: {
    checks: string[];
    before: Record<string, string | null>;
    after: Record<string, string | null>;
    passed: boolean | null;
    health_status?: string;
  } | null;
  audit: AuditEvent[];
}

export interface Incident {
  id: string;
  title: string;
  server_id?: string | null;
  os_family?: string | null;
  symptoms: string[];
  event_ids: number[];
  finding_rules: string[];
  root_cause?: string | null;
  resolution?: string | null;
  runbook_ids: string[];
  status: string;
  verified: boolean;
  occurrences: number;
  created_at: string;
  tags: string[];
}

export interface Runbook {
  id: string;
  title: string;
  description: string;
  category: string;
  risk: string;
  ssm_document: string;
  script: string;
  parameters: { name: string; description: string; pattern: string; example: string }[];
  revalidate_checks: string[];
}

export interface Baseline {
  collected_at: string;
  role: string;
  server: { hostname: string; fqdn?: string; domain?: string; instance_id?: string | null; ip_addresses: string[]; location?: string | null };
  os: { caption: string; version: string; architecture: string; last_boot?: string; pending_reboot: boolean; timezone?: string };
  hardware: { manufacturer?: string; model?: string; cpu_cores?: number; memory_gb?: number; firmware?: string; disks: { drive: string; size_gb: number; free_gb: number; is_system: boolean }[] };
  network: { adapters: { name: string; ip_addresses: string[]; dns_servers: string[]; dhcp_enabled: boolean }[]; listening_ports: { port: number; protocol: string; process?: string }[]; connectivity_tests: { target: string; port: number; success: boolean; purpose?: string; latency_ms?: number | null }[]; hosts_file_entries: string[] };
  dns: { servers: string[]; search_suffixes: string[]; resolution_tests: { name: string; resolved: boolean; addresses: string[] }[] };
  identity: { domain_joined: boolean; domain?: string; domain_controller?: string; secure_channel_ok?: boolean | null; kerberos_tgt_ok?: boolean | null; time_source?: string; time_skew_seconds?: number | null; spns: string[] };
  applications: { name: string; version?: string; publisher?: string }[];
  services: { name: string; display_name?: string; status: string; start_mode: string; account?: string }[];
  scheduled_tasks: { name: string; path: string; run_as?: string; last_result?: number | null }[];
  service_accounts: { account: string; type: string; used_by: string[] }[];
  roles_features: string[];
  certificates: { subject: string; not_after: string }[];
  performance: { cpu_avg_pct?: number; cpu_p95_pct?: number; memory_avg_pct?: number; disk_latency_ms?: number; network_mbps?: number };
  event_logs: { log: string; event_id: number; level: string; source: string; message: string; count: number; time_created: string }[];
}

export interface ServerProfile {
  server: ServerRecord;
  source_baseline: Baseline | null;
  target_baseline: Baseline | null;
  readiness: ReadinessReport | null;
  comparison: ComparisonReport | null;
  troubleshooting: TroubleshootingResult[];
  remediations: RemediationRequest[];
  investigations: InvestigationSummary[];
  snapshots: { role: string; key: string; collected: string }[];
}

export interface Overview {
  servers: number;
  stages: Record<string, number>;
  readiness: Record<string, number>;
  health: Record<string, number>;
  avg_readiness: number | null;
  pending_approvals: number;
  remediations: number;
  incidents: number;
  mode: string;
  ai_provider: string;
  agent_provider: string;
  knowledge_backend: string;
  executor: string;
}

export interface InvestigationStep {
  id: string;
  turn: number;
  tool: string;
  input: Record<string, unknown>;
  reasoning?: string | null;
  summary: string;
  output: string;
  is_error: boolean;
  started_at: string;
  duration_ms: number;
}

export interface ProposedRemediation {
  step_id: string;
  runbook_id: string;
  parameters: Record<string, string>;
  rationale: string;
  addresses?: string | null;
  executable: boolean;
  policy_notes: string[];
}

export interface Investigation {
  id: string;
  server_id: string;
  question?: string | null;
  requested_by: string;
  provider: string;
  status: "running" | "completed" | "budget_exhausted" | "failed";
  created_at: string;
  finished_at?: string | null;
  budget: { max_turns: number; max_diagnostics: number; max_seconds: number; turns: number; diagnostics: number };
  steps: InvestigationStep[];
  proposals: ProposedRemediation[];
  conclusion?: { summary: string; root_causes: RootCause[]; next_checks: string[] } | null;
  warnings: string[];
  usage: Record<string, number>;
  error?: string | null;
}

export interface InvestigationSummary {
  id: string;
  status: Investigation["status"];
  created_at: string;
  question?: string | null;
  provider: string;
  requested_by: string;
}
