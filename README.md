# PromptShield — LLM Security Firewall & OWASP Red-Team Gateway

[![CI](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/ci.yml)
[![CD](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/cd.yml/badge.svg)](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/cd.yml)
[![CodeQL](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/codeql.yml/badge.svg)](https://github.com/hizkyas/promptshield-llm-firewall/actions/workflows/codeql.yml)

PromptShield is a full-stack AI Security reverse-proxy firewall that protects LLM and RAG applications against **OWASP LLM Top 10** attacks (prompt injection, indirect RAG poisoning, system-prompt leakage, tool/SQL abuse, and PII/API-key exfiltration).

## Security Pipeline

1. **De-Obfuscation Layer:** Strips zero-width Unicode evasion characters and decodes embedded Base64 attack payloads before inspection.
2. **OWASP Rule Engine + Custom Policies:** Matches `LLM01` (role overrides, delimiter spoofing), `LLM02` (secret exfiltration), `LLM05` (SQL/SSRF tool abuse), `LLM07` (system prompt leak), and custom blocked terms in `enforce` or `monitor` mode.
3. **Supervised ML Injection Classifier:** Cross-validated `TF-IDF` + `LogisticRegression` / `ComplementNB` / `Calibrated LinearSVC` ensemble returning attack probability and top trigger n-grams.
4. **Inbound & Outbound DLP + Canary Tokens:** Redacts API keys (`sk-`, `AIza`, `ghp_`, `AKIA`), SSNs, and emails, and embeds per-request canary tokens to block system-prompt leakage on the return path.
5. **Automated OWASP Red-Team Suite:** One-click 10-probe adversarial benchmark reporting detection rate, false positives, and overall security score.

## Quick Start

```bash
# Backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm install && npm run dev
```

Open `http://localhost:3000`, click **Try 1-Click SOC Demo**, and explore the Firewall Playground, Traffic Logs, OWASP Red-Team Suite, Policy Engine, and ML Model Card.

## Enterprise & Scale Capabilities

- **Streaming SSE DLP Guard (`POST /api/v1/proxy/stream`):** Inspects rolling token buffers mid-stream and aborts generation on canary/secret leakage.
- **Indirect RAG Context Firewall (`POST /api/v1/scan/context`):** Quarantines poisoned document chunks before they reach the LLM context window.
- **Scoped API Keys & Redis Rate Limiting (`/api/v1/api-keys`):** Issues `SHA-256` hashed `ps_live_` keys with per-tenant sliding-window RPM quotas.
- **Semantic Jailbreak Vector Guard (`backend/app/ml/semantic_guard.py`):** Cosine-similarity check against known OWASP attack archetypes.
- **SIEM CEF Export & Signed Webhooks (`/api/v1/telemetry/export.cef`, `/api/v1/webhooks`):** ArcSight CEF logs + HMAC-SHA256 webhook alerts.
- **Drop-In OpenAI-Compatible Proxy (`POST /v1/chat/completions`):** Supports `Authorization: Bearer ps_live_...`, JSON & SSE `stream: true`, and `X-PromptShield-*` verdict headers.
- **Enterprise SOC Console:** Includes the **RAG Firewall** tab, **API Keys & SDK Snippet**, **SIEM CEF Export & Webhooks**, and **Policy-as-Code** JSON export.
- **Kubernetes, Security & ADRs:** Helm chart with HPA (`k8s/promptshield/`), Dependabot (`.github/dependabot.yml`), and Architecture Decision Records (`docs/adr/`).
- **Wazuh-Inspired XDR & FIM:** Maps every alert to **Rule Levels (0–15)**, **MITRE ATLAS** (`AML.T0051`, `AML.T0024`, `AML.T0044`, `AML.T0054`), and compliance tags (`SOC2`, `GDPR`, `HIPAA`), runs **5-minute burst correlation + Active Response** (auto-suspending compromised `ps_live_` keys or escalating `monitor → enforce`), and provides **SHA-256 Prompt/RAG Integrity Monitoring (FIM)** + Threat Hunting search.
- **Cloud & Observability:** Postgres + Redis Compose, `render.yaml`, `frontend/vercel.json`, `k6` load test (`loadtests/k6_firewall.js`), Grafana dashboard (`observability/grafana-dashboard.json`), and GHCR CD (`cd.yml`).
