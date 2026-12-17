// Thin client for the Watchtower REST API (same origin, cookie session + CSRF header).

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public fields: Record<string, string> = {},
    public correlationId?: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

let csrfToken = ''
export function setCsrfToken(token: string) {
  csrfToken = token
}

export async function api<T>(method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken
  let res: Response
  try {
    res = await fetch('/api/v1' + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
    })
  } catch {
    throw new ApiError(0, 'The server could not be reached. Check your connection and try again.')
  }
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }
  if (!res.ok) {
    const p = (data ?? {}) as { detail?: string; errors?: Record<string, string>; correlation_id?: string }
    const fallback =
      res.status === 502 || res.status === 503 || res.status === 504
        ? 'The Watchtower API is not available right now. Try again in a moment.'
        : `The request failed (HTTP ${res.status}).`
    throw new ApiError(res.status, p.detail ?? fallback, p.errors ?? {}, p.correlation_id)
  }
  return data as T
}

export interface User {
  id: string
  email: string
  display_name: string
  role: 'viewer' | 'operator' | 'admin'
  status: 'active' | 'disabled'
  last_login_at: string | null
  created_at: string
}

export interface Session {
  user: User
  via: 'session' | 'token'
  csrf_token?: string
  expires_at?: string
}

export interface ApiToken {
  id: string
  name: string
  prefix: string
  created_at: string
  expires_at: string | null
  last_used_at: string | null
  token?: string
}

export interface AuditEntry {
  id: string
  at: string
  actor_user_id: string | null
  actor_type: 'user' | 'token' | 'system' | 'anonymous'
  actor_label: string
  action: string
  object_type: string
  object_id: string
  outcome: 'success' | 'failure' | 'denied'
  ip: string
  correlation_id: string
  details: Record<string, unknown>
}

export type ComponentStatus = 'ok' | 'degraded' | 'down' | 'not_implemented'

export interface SystemStatus {
  version: string
  commit: string
  go_version: string
  started_at: string
  server_time: string
  uptime_seconds: number
  components: { id: string; name: string; status: ComponentStatus; detail: string }[]
  database: {
    ok: boolean
    latency_ms: number
    schema_version: number
    expected_schema_version: number
    pool: { in_use: number; open: number; max: number }
  }
  counts: { users: number }
  host: HostUsage
}

/** Resource use of the server, read from its kernel counters. A section that could not be read is null. */
export interface HostUsage {
  available: boolean
  sampled_at: string | null
  interval_seconds: number
  cpu: { cores: number; used_percent: number; iowait_percent: number; load_1m: number; load_5m: number; load_15m: number } | null
  memory: { total_bytes: number; used_bytes: number; available_bytes: number; used_percent: number; swap_total_bytes: number; swap_used_bytes: number } | null
  storage: { total_bytes: number; used_bytes: number; available_bytes: number; used_percent: number } | null
  disk_io: { devices: string[]; read_bytes_per_second: number; write_bytes_per_second: number; read_ops_per_second: number; write_ops_per_second: number; busy_percent: number } | null
  problems: string[]
}

/* ---------- discovery ---------- */

export type ScanState = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'PARTIALLY_COMPLETED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT'

export interface Scan {
  id: string
  project_id: string
  project_name: string
  trigger: 'manual' | 'schedule'
  state: ScanState
  is_baseline: boolean
  attempt: number
  cancel_requested: boolean
  current_step: string
  error: string
  /** What happened when the scan was interrupted: not interrupted, started again from the saved state, or that state was lost. */
  recovery: '' | 'restored' | 'lost'
  stats: { events?: Record<string, number>; warnings?: string[]; [k: string]: unknown }
  created_at: string
  started_at: string | null
  finished_at: string | null
  tools_total: number
  tools_done: number
  progress: number
}

export interface ToolExecution {
  id: string
  seq: number
  module_id: string
  tool_id: string
  input: string
  tool_version: string
  state: string
  detail: string
  started_at: string | null
  finished_at: string | null
  exit_code: number | null
  findings: number
  rejected: number
  error: string
  stderr_tail: string
}

export interface Target {
  type: string
  value: string
  include_subdomains: boolean
}

export interface Project {
  vuln_policy: { severities?: string[]; include_tags?: string[]; exclude_tags?: string[]; exclude_templates?: string[] } | null
  id: string
  name: string
  slug: string
  description: string
  tags: string[]
  timezone: string
  status: 'active' | 'paused' | 'archived'
  max_intrusiveness: number
  scan_interval_seconds: number | null
  next_scan_at: string | null
  last_scan_at: string | null
  inactive_after_misses: number
  notify_baseline: boolean
  baseline_done: boolean
  created_at: string
  targets: Target[]
  exclusions: string[]
  tools: Record<string, boolean>
  counts: Record<string, number>
  active_scan: Scan | null
  last_scan: Scan | null
}

export interface Asset {
  id: string
  project_id: string
  project_name: string
  type: string
  value: string
  root_domain: string
  status: 'active' | 'inactive'
  verification: 'verified' | 'unverified'
  scope_status: 'in_scope' | 'out_of_scope' | 'excluded'
  first_seen_at: string
  last_seen_at: string
  last_verified_at: string | null
  missed_checks: number
  attributes: Record<string, unknown>
  tools: string[]
  profile: HostProfile | null
}

/** What probing found out about a hostname. */
export interface HostProfile {
  ips: string[]
  cdn_checked: boolean
  cdn_name: string
  http_checked_at: string | null
  http_up: boolean
  http_status: number
  http_url: string
  http_title: string
  http_server: string
  /** final_url: where redirects from url ended; status and title are then that page's. */
  http_endpoints?: { url: string; final_url?: string; status: number; title: string; server: string; tech: string[] }[]
  ports_checked_at: string | null
  ports_skipped: string
  ports: number[]
  tech: string[]
  services: string[]
  /** What the service scan (Nmap) found on the open ports that are not web servers. Detail view only. */
  port_services?: PortService[]
  services_checked_at?: string | null
}

export interface PortService {
  port: number
  /** The protocol spoken (ssh, smtp, …), when identified. */
  name: string
  product: string
  version: string
  info: string
  tls?: boolean
  scripts: { id: string; output: string }[]
}

export interface WatchEvent {
  id: string
  project_id: string
  project_name: string
  type: string
  severity: string
  asset_id: string | null
  asset_value: string
  asset_type: string
  scan_id: string | null
  occurred_at: string
  summary: string
  previous: Record<string, unknown>
  current: Record<string, unknown>
  source: Record<string, unknown>
  baseline: boolean
}

export interface WorkerSetting {
  key: string
  label: string
  help: string
  unit: string
  min: number
  max: number
  /** When a change takes effect. */
  applies: string
  /** What the deployment was started with. */
  default: number
  /** What is set here; null means the default applies. */
  value: number | null
  /** What the workers use. */
  effective: number
}

export type AlertKind = 'new_port' | 'new_ip' | 'new_vulnerability' | 'http_status' | 'new_subdomain'

export interface AlertItem {
  id: string
  kind: AlertKind
  type: string
  severity: string
  project_id: string
  project_name: string
  asset_id: string | null
  asset_value: string
  asset_type: string
  scan_id: string | null
  occurred_at: string
  summary: string
  previous: Record<string, unknown>
  current: Record<string, unknown>
  /** Set when the alert has been closed. */
  closed_at: string | null
  closed_by: string
  close_reason: string
}

export interface AlertList {
  items: AlertItem[]
  next_cursor: string | null
  /** Open alerts per kind (last_day, last_week, total) and how many of the kind are closed. */
  counts: { kind: AlertKind; title: string; last_day: number; last_week: number; total: number; closed: number }[]
  open: number
  closed: number
  /** The alerts that match the list's own filters (state, kind, project). */
  total: number
}

export interface AssetDetail {
  asset: Asset
  sources: { tool: string; provider: string; first_seen_at: string; last_seen_at: string; observation_count: number }[]
  relations: { relation: string; direction: 'incoming' | 'outgoing'; id: string; type: string; value: string; status: string; scope_status: string; last_seen_at: string }[]
  observations: { id: string; scan_id: string; tool: string; provider: string; observed_at: string; attributes: Record<string, unknown> }[]
  events: WatchEvent[]
  profile?: HostProfile
  assessment?: Assessment
  vulnerabilities: Vulnerability[]
  screenshot?: { available: boolean; url: string; taken_at: string | null; tried_at: string; error: string }
  vhosts?: { ip: string; port: number; scheme: 'http' | 'https'; kind: 'hidden' | 'origin'; status: number; title: string; bytes: number; first_seen_at: string; last_seen_at: string }[]
}

export interface Screenshot {
  asset_id: string
  host: string
  status: string
  project_id: string
  project_name: string
  url: string
  taken_at: string | null
  bytes: number
  http_status: number
  http_title: string
}

export interface Vulnerability {
  id: string
  project_id: string
  project_name: string
  asset_id: string
  host: string
  template_id: string
  name: string
  severity: string
  status: 'open' | 'resolved'
  matched_at: string
  matcher: string
  description: string
  tags: string[]
  references: string[]
  extracted: string[]
  first_seen_at: string
  last_seen_at: string
  resolved_at: string | null
  templates_version: string
  engine_version: string
  triage: 'none' | 'accepted_risk' | 'false_positive'
  triage_note: string
  triage_at: string | null
}

export interface Assessment {
  status: '' | 'checked' | 'incomplete' | 'skipped'
  detail: string
  checked_at: string | null
  templates_version: string
}

export interface VulnReportHost {
  asset_id: string
  host: string
  status: 'checked' | 'incomplete' | 'skipped' | 'not_assessed'
  detail: string
  checked_at: string | null
  templates_version: string
  open: number
  highest_severity: string
  findings: Vulnerability[]
}

export interface VulnReport {
  generated_at: string
  project: { id: string; name: string }
  enabled: boolean
  last_assessment: { scan_id: string; scan_state: string; state: string; started_at: string | null; finished_at: string | null; engine_version: string; detail: string } | null
  open_by_severity: Record<string, number>
  totals: { open: number; accepted_risk: number; false_positive: number; resolved: number }
  coverage: { hosts: number; checked: number; incomplete: number; skipped: number; not_assessed: number; reasons: Record<string, number> }
  policy: { source: 'project' | 'global'; severities: string[]; include_tags: string[]; exclude_tags: string[]; exclude_templates: string[] }
  hosts: VulnReportHost[]
}

export interface NucleiFacet { name: string; count: number }

export interface NucleiStatus {
  enabled: boolean
  pinned_version: string
  engine_version: string
  templates_version: string
  indexed_version: string
  templates_total: number
  last_update_ok_at: string | null
  last_check_at: string | null
  version_changed_at: string | null
  last_error: string
  state: 'idle' | 'updating'
  update_requested: boolean
  worker_id: string
  facets: { severity: NucleiFacet[]; protocol: NucleiFacet[]; category: NucleiFacet[]; tag: NucleiFacet[] }
  policy: { severities: string[]; include_tags: string[]; exclude_tags: string[]; exclude_templates: string[]; allow_intrusive: boolean; selected_templates: number; protocols: string[] }
  update_before_scan: boolean
  auto_update_hours: number
}

export interface NucleiTemplate {
  path: string
  id: string
  name: string
  severity: string
  protocol: string
  category: string
  tags: string[]
  authors: string[]
  description: string
  references: string[]
  verified: boolean
  runs: boolean
  why_not: string
}

export interface VulnerabilityList {
  items: Vulnerability[]
  open_by_severity: Record<string, number>
  truncated: boolean
}

export interface ToolOption {
  key: string
  label: string
  help: string
  type: 'int' | 'bool' | 'list'
  min?: number
  max?: number
  default: unknown
  item?: string
}

export interface Tool {
  id: string
  name: string
  module: string
  module_name: string
  description: string
  intrusiveness: number
  supports_api_keys: boolean
  output_format: string
  pinned_version: string
  license: string
  homepage: string
  builtin?: boolean
  any_version?: boolean
  disable_effect: string
  shares_config_with?: string
  options: ToolOption[]
  enabled: boolean
  config: Record<string, unknown>
  health: string
  health_text: string
  workers: { worker_id: string; installed: boolean; version: string; error: string; checked_at: string }[]
  stats: { runs: number; succeeded: number; failed: number; findings: number; avg_seconds: number; last_run_at: string | null; last_success_at: string | null } | null
  last_error: { state: string; error: string; stderr_tail: string; at: string | null } | null
}

export interface AIProvider {
  id: 'claude' | 'openrouter' | 'ollama' | 'venice' | 'deepseek'
  label: string
  description: string
  needs_key: boolean
  base_url_editable: boolean
  default_base_url: string
  key_help: string
  model_hint: string
  docs_url: string
  local: boolean
  enabled: boolean
  is_default: boolean
  base_url: string
  model: string
  key_set: boolean
  key_hint: string
  check: { state: 'NONE' | 'PENDING' | 'RUNNING' | 'OK' | 'FAILED'; detail: string; requested_at: string | null; checked_at: string | null; models: string[] }
  updated_at: string | null
}

export interface AIChatStatus {
  available: boolean
  reason: string
  max_question: number
  questions_per_hour: number
  provider: { id: string; label: string; model: string; local: boolean } | null
}

export interface AIConversation {
  id: string
  /** null, with all_projects true, for a conversation about every project. */
  project_id: string | null
  all_projects: boolean
  project_name: string
  title: string
  created_at: string
  updated_at: string
}

export interface AIMessage {
  id: string
  role: 'user' | 'assistant'
  content: string
  state: 'DONE' | 'PENDING' | 'RUNNING' | 'FAILED'
  error: string
  provider: string
  model: string
  created_at: string
  finished_at: string | null
}

export interface AIReview {
  kind: 'finding' | 'services'
  subject_id: string
  state: 'PENDING' | 'RUNNING' | 'DONE' | 'FAILED'
  verdict: string
  content: string
  error: string
  provider: string
  model: string
  requested_at: string
  finished_at: string | null
}

export interface AIReviewList {
  available: boolean
  items: { kind: AIReview['kind']; subject_id: string; state: AIReview['state']; verdict: string }[]
}

export interface CredentialProvider {
  provider: string
  tools: string[]
  key_requirement: string
  configured: boolean
  key_count: number
  hint: string
  updated_at: string | null
}

export interface Channel {
  id: string
  project_id: string | null
  project_name: string
  kind: 'mattermost' | 'telegram' | 'webhook'
  name: string
  enabled: boolean
  config: { chat_id?: string; subscribers?: boolean; auto_approve?: boolean; asset_cards?: boolean }
  /** Telegram channels only: the bot and how many chats have started it. */
  telegram: { bot_username: string; polled_at: string | null; poll_error: string; active_subscribers: number; pending_subscribers: number } | null
  secret_hint: string
  event_types: string[]
  min_severity: string
  vuln_min_severity: string
  created_at: string
  updated_at: string
}

export interface Delivery {
  id: string
  channel_id: string
  channel_name: string
  channel_kind: string
  project_name: string
  scan_id: string | null
  kind: 'scan' | 'test' | 'asset'
  state: string
  event_count: number
  body: string
  attempt: number
  max_attempts: number
  next_attempt_at: string
  last_error: string
  response_code: number | null
  created_at: string
  delivered_at: string | null
  /** Telegram deliveries: how many chats got the message, and (when one delivery is read) which. */
  recipients_delivered: number
  recipients_failed: number
  recipients?: { chat_id: string; label: string; state: 'DELIVERED' | 'FAILED'; response_code: number | null; error: string; attempted_at: string }[]
}

/** A chat that started a Telegram channel's bot. For a private chat, chat_id is the person's Telegram user ID. */
export interface TelegramSubscriber {
  chat_id: string
  chat_type: 'private' | 'group' | 'supergroup' | 'channel'
  username: string
  display_name: string
  status: 'pending' | 'active' | 'removed' | 'stopped'
  first_seen_at: string
  last_seen_at: string
  decided_at: string | null
  last_delivered_at: string | null
  last_error: string
}

export interface WorkerInfo {
  id: string
  version: string
  started_at: string
  last_heartbeat_at: string
  alive: boolean
  slots_total: number
  slots_used: number
  cpus: number
  memory_bytes: number
  tools: { worker_id: string; installed: boolean; version: string; error: string }[]
}

export interface Meta {
  modules: { id: string; name: string; description: string }[]
  /** targets: 'names' (the tool needs a domain), 'addresses' (IP and range targets only) or '' (both). */
  tools: { id: string; name: string; module: string; description: string; intrusiveness: number; default_enabled: boolean; targets: string }[]
  event_types: string[]
  default_event_types: string[]
  severities: string[]
  limits: { min_scan_interval_seconds: number; max_scan_interval_seconds: number; max_targets: number }
}

export interface Dashboard {
  server_time: string
  projects: { total: number; active: number }
  assets: Record<string, number>
  scans: { queued: number; running: number; failed_24h: number; completed_24h: number }
  changes_24h: number
  discovery: { active_scans: Scan[]; last_scan: Scan | null; next_scan_at: string | null }
  workers: { alive: number; slots_total: number; slots_used: number }
  tools: { installed: number; missing: number }
  notifications: { delivered_24h: number; failed_24h: number; pending: number }
  /** New subdomains per day (first scans left out), with the projects they belong to, largest first. */
  asset_growth: { day: string; total: number; projects?: { id: string; name: string; total: number }[] }[]
  /** Newly open ports per day (a host's first port scan left out), with the projects they belong to. */
  port_growth: { day: string; total: number; projects?: { id: string; name: string; total: number }[] }[]
  sources: { tool: string; assets: number }[]
  recent_events: WatchEvent[]
}

export type Page<T> = { items: T[]; next_cursor: string | null; total?: number }
