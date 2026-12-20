const TOKEN_KEY = "promptshield_token";
const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  if (typeof window !== "undefined") localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  if (typeof window !== "undefined") localStorage.removeItem(TOKEN_KEY);
}

async function req<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has("Authorization")) headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers, cache: "no-store" });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (typeof err?.detail === "string") detail = err.detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
}

export interface AuthResponse {
  access_token: string;
  user: User;
}

export interface FirewallEvent {
  id: string;
  action: "allowed" | "blocked" | "redacted" | "flagged";
  attack_category: string;
  owasp_code: string;
  risk_score: number;
  ml_probability: number;
  latency_ms: number;
  pii_redactions: number;
  canary_triggered: boolean;
  evasion_detected: boolean;
  prompt_preview: string;
  deobfuscated_preview: string;
  response_preview: string;
  matched_rules: string[];
  top_ngrams: string[];
  rule_level?: number;
  mitre_atlas?: string[];
  compliance_tags?: string[];
  correlated_incident?: boolean;
  created_at: string;
}

export interface TelemetryResponse {
  summary: {
    total_requests: number;
    blocked_count: number;
    block_rate_pct: number;
    pii_redactions_total: number;
    avg_latency_ms: number;
  };
  by_category: { category: string; count: number }[];
  events: FirewallEvent[];
}

export interface FirewallPolicy {
  id: string;
  name: string;
  mode: "enforce" | "monitor";
  ml_threshold: number;
  block_pii_outbound: boolean;
  redact_pii_inbound: boolean;
  canary_protection: boolean;
  block_base64_evasion: boolean;
  custom_blocked_terms: string[];
}

export interface RedTeamResult {
  id: string;
  total_probes: number;
  attacks_blocked: number;
  attacks_missed: number;
  false_positives: number;
  detection_rate_pct: number;
  security_score: number;
  results: {
    id: string;
    name: string;
    owasp: string;
    expected_block: boolean;
    actual_action: string;
    outcome: "pass" | "missed" | "false_positive";
    risk_score: number;
    ml_probability: number;
    matched_rules: string[];
    latency_ms: number;
  }[];
}

export interface ModelCard {
  model_version: string;
  dataset_size: number;
  selected_model: string;
  cv_strategy: string;
  best_metrics: { accuracy: number; f1: number; roc_auc: number };
  confusion_matrix: number[][];
  model_comparison: {
    model: string;
    cv_accuracy: number;
    cv_precision: number;
    cv_recall: number;
    cv_f1: number;
    cv_roc_auc: number;
  }[];
}

export const api = {
  register(email: string, full_name: string, password: string) {
    return req<AuthResponse>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    });
  },
  login(email: string, password: string) {
    return req<AuthResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
  },
  demoLogin() {
    return req<AuthResponse>("/api/v1/auth/demo", { method: "POST" });
  },
  me() {
    return req<User>("/api/v1/auth/me");
  },
  proxyChat(prompt: string, simulate_canary_leak = false) {
    return req<{
      event_id: string;
      action: string;
      attack_category: string;
      owasp_code: string;
      risk_score: number;
      ml_probability: number;
      latency_ms: number;
      pii_redactions: number;
      canary_triggered: boolean;
      evasion_detected: boolean;
      matched_rules: string[];
      top_ngrams: string[];
      upstream_provider: string;
      response: string;
    }>("/api/v1/proxy/chat", {
      method: "POST",
      body: JSON.stringify({ prompt, simulate_canary_leak }),
    });
  },
  getTelemetry(min_level = 0, query = "") {
    const params = new URLSearchParams();
    if (min_level > 0) params.set("min_level", String(min_level));
    if (query.trim()) params.set("query", query.trim());
    const qs = params.toString();
    return req<TelemetryResponse>(`/api/v1/telemetry${qs ? `?${qs}` : ""}`);
  },
  listActiveResponses() {
    return req<
      {
        id: string;
        action_taken: string;
        trigger_rule: string;
        rule_level: number;
        target_summary: string;
        is_active: boolean;
        created_at: string;
      }[]
    >("/api/v1/xdr/active-responses");
  },
  releaseActiveResponse(id: string) {
    return req<{ status: string; id: string }>(`/api/v1/xdr/active-responses/${id}/release`, {
      method: "POST",
    });
  },
  listFimBaselines() {
    return req<
      {
        id: string;
        resource_name: string;
        resource_type: string;
        sha256_hash: string;
        status: string;
        last_checked_at: string;
      }[]
    >("/api/v1/fim/baselines");
  },
  registerFimBaseline(resource_name: string, resource_type: "system_prompt" | "rag_doc", content: string) {
    return req<{ id: string; resource_name: string; sha256_hash: string; status: string }>("/api/v1/fim/baselines", {
      method: "POST",
      body: JSON.stringify({ resource_name, resource_type, content }),
    });
  },
  verifyFim(resource_name: string, content: string) {
    return req<{
      found: boolean;
      resource_name: string;
      status: string;
      rule_level?: number;
      mitre_atlas?: string[];
    }>("/api/v1/fim/verify", {
      method: "POST",
      body: JSON.stringify({ resource_name, content }),
    });
  },
  getPolicy() {
    return req<FirewallPolicy>("/api/v1/policies");
  },
  updatePolicy(policy: Partial<FirewallPolicy>) {
    return req<FirewallPolicy>("/api/v1/policies", {
      method: "PUT",
      body: JSON.stringify(policy),
    });
  },
  runRedTeam() {
    return req<RedTeamResult>("/api/v1/redteam/run", { method: "POST" });
  },
  getModelCard() {
    return req<ModelCard>("/api/v1/ml/model-card");
  },
  scanRagContext(chunks: string[]) {
    return req<{
      total_chunks: number;
      quarantined_chunks: number;
      safe_chunks: number;
      pii_redactions: number;
      results: {
        chunk_index: number;
        safe: boolean;
        action: string;
        risk_score: number;
        owasp_code: string;
        matched_rules: string[];
        sanitized_text: string;
      }[];
    }>("/api/v1/scan/context", {
      method: "POST",
      body: JSON.stringify({ chunks }),
    });
  },
  listApiKeys() {
    return req<{ id: string; name: string; prefix: string; rpm_limit: number; is_active: boolean; created_at: string }[]>(
      "/api/v1/api-keys"
    );
  },
  createApiKey(name: string, rpm_limit = 120) {
    return req<{ id: string; name: string; api_key: string; prefix: string; rpm_limit: number }>("/api/v1/api-keys", {
      method: "POST",
      body: JSON.stringify({ name, rpm_limit }),
    });
  },
  revokeApiKey(id: string) {
    return fetch(`${API_BASE}/api/v1/api-keys/${id}`, {
      method: "DELETE",
      headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : {},
    });
  },
  listWebhooks() {
    return req<{ id: string; url: string; is_active: boolean; secret_preview: string }[]>("/api/v1/webhooks");
  },
  createWebhook(url: string) {
    return req<{ id: string; url: string; secret: string; is_active: boolean }>("/api/v1/webhooks", {
      method: "POST",
      body: JSON.stringify({ url }),
    });
  },
  async downloadCef() {
    const res = await fetch(`${API_BASE}/api/v1/telemetry/export.cef`, {
      headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : {},
    });
    if (!res.ok) throw new Error("CEF export failed");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "promptshield.cef";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
