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
  getTelemetry() {
    return req<TelemetryResponse>("/api/v1/telemetry");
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
};
