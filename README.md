# Atlas: AI Agent Runtime Security Control Plane

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: >=3.12](https://img.shields.io/badge/Python->=3.12-brightgreen.svg)](https://python.org)
[![Framework: MITRE ATLAS](https://img.shields.io/badge/Taxonomy-MITRE_ATLAS_2026.1-red.svg)](https://atlas.mitre.org)
[![Framework: OWASP Agentic](https://img.shields.io/badge/OWASP-Agentic_Top_10_2026-orange.svg)](https://owasp.org)
[![Framework: NIST AI RMF](https://img.shields.io/badge/NIST-AI_RMF_/_CAISI-purple.svg)](https://www.nist.gov/caisi)

Atlas is a reference implementation of an inline security gateway for AI-agent requests and tool calls. It provides policy-based authorization, content inspection, tenant-aware audit records, and mappings to established AI security frameworks.

> **Project status:** active development. Atlas demonstrates enforceable runtime controls, but production adoption still requires deployment-specific threat modeling, protected signing keys, external audit-log retention, and operational validation.

---

## The Security Trilogy Context

Atlas completes the enterprise AI and cloud security trilogy:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Enterprise Security Trilogy                     │
├─────────────────┬───────────────────────────────┬──────────────────────┤
│ 1. Sentinel     │ Threat Hunting & SIEM/SOAR    │ MITRE ATT&CK         │
│ 2. Athena       │ Continuous Cloud Authorization│ NIST SP 800-53       │
│ 3. Atlas        │ AI Agent Runtime Control Plane│ MITRE ATLAS / OWASP  │
└─────────────────┴───────────────────────────────┴──────────────────────┘
```

---

## Why Atlas? The Runtime Gap

Many AI security frameworks focus primarily on guidance, evaluation, or governance. Atlas explores how those requirements can be translated into runtime controls:
* **NIST AI RMF & ISO 42001** tell you what to govern at rest.
* **MITRE ATLAS & OWASP Agentic Top 10** catalog how multi-step agent attacks execute.
* **Content guardrails** typically focus on model inputs and outputs; Atlas additionally evaluates tool capabilities, structured arguments, and delegated authority.

In February 2026, **NIST's CAISI launched the AI Agent Standards Initiative** specifically because of the critical absence of runtime authorization and verifiable agent identity. **Atlas is the open-source reference implementation of that runtime control plane.**

---

## Architecture Overview

```mermaid
flowchart TB
    User([Authenticated User\nJWT / Scopes]) --> Orchestrator[Agent Orchestrator\nLangChain / CrewAI / AutoGen / MCP]
    
    subgraph Atlas[" Atlas Control Plane (Inline Gateway) "]
        direction TB
        
        subgraph Ingress[" 1. Ingress & De-obfuscation Filter "]
            PI[Prompt Injection & Jailbreak Detector]
            Deob[Recursive De-obfuscator - URL / Base64 / Hex]
            Canary[Synthetic Canary Trap Engine]
        end
        
        subgraph PEP[" 2. Policy Enforcement Point (PEP) "]
            PDP[Python Policy Decision Point]
            SQLAST[SQL AST Inspector & Auto-Rewriter - SQLGlot]
            ShellAST[Shell AST Inspector - Bashlex]
            AuthZen[Delegated Scope Bounding]
            StepUp[Human-in-the-Loop Gate]
            LoopGuard[Circuit Breaker / Budget Limiter]
        end
        
        subgraph Scrubber[" 3. Inter-Tool & Context Scrubber "]
            IndirectPI[Indirect Injection / Context Poisoning Filter]
            SecretScrub[Secret & Credential Redactor]
        end
        
        subgraph Audit[" 4. Cryptographic Audit Ledger & Dashboard "]
            HashChain[SHA-256 Hash-Chained Receipts]
            Taxonomy[ATLAS / OWASP / NIST Telemetry Mapper]
            UI[Real-Time Visual Observability Dashboard]
        end
    end
    
    Orchestrator -->|1. Prompt| Ingress
    Ingress --> LLM[(Foundation Model\nOpenAI / Anthropic / Local)]
    
    LLM -->|2. Tool Proposal| PEP
    PEP -->|Authorized & Rewritten Call| Tools[(Databases / APIs / Shell / MCP Servers)]
    PEP -.->|Denied / Step-Up Required| Orchestrator
    
    Tools -->|3. Raw Tool Return / RAG| Scrubber
    Scrubber -->|Sanitized Context| Orchestrator
    
    PEP --> Audit
    Scrubber --> Audit
```

---

## Key Capabilities

### 1. Action Authorization & Least Agency (Python Policy Engine + AST Parsers)
Evaluates every tool invocation proposal before execution:
$$\text{Decision} = f(\text{User Identity}, \text{Agent Role}, \text{Requested Tool}, \text{Parsed AST Arguments}, \text{Session Depth})$$
- **SQL AST Inspection & Autonomous Rewriting (`sqlglot`)**: Blocks destructive verbs (`DROP`, `DELETE`, `TRUNCATE`), restricts sensitive tables (`credentials`, `salary_records`), and autonomously injects safety limits (`LIMIT 100`) and tenant isolation clauses (`WHERE tenant_id = '...'`) on `SELECT`/`UPDATE`/`DELETE`. For `INSERT`, tenant isolation is only enforced when the statement uses an explicit column list (`INSERT INTO t (tenant_id, ...) VALUES (...)`): a mismatched `tenant_id` value is denied, and a missing one is auto-injected. Positional `INSERT ... VALUES (...)` (no column list) and `INSERT ... SELECT` are not currently introspected and pass through unmodified — this requires table-schema knowledge the rewriter doesn't have.
- **Shell AST Inspector (`bashlex`)**: Intercepts dangerous binary invocations (`rm -rf /`, `chmod 777`), subshell expansions (`$(...)`), reverse shells (`/dev/tcp/`, `nc -e`), and pipe-to-interpreter attacks (`curl ... | sh`).
- **Recursive De-obfuscation Engine**: Unpacks nested Base64, URL-encoded (`%2e%2e%2f`), hex-escaped, and Unicode homoglyphs before evaluation.
- **Filesystem Containment**: Blocks directory traversal (`../`) and sensitive file patterns (`.env`, `id_rsa`).
- **Network Egress Guard**: Blocks SSRF targeting Cloud Instance Metadata (`169.254.169.254`) and unauthorized webhook destinations.
- **Budget Circuit Breakers**: Halts runaway agent loops when step depth or token spend caps are exceeded.

### 2. Native Model Context Protocol (MCP) Security Gateway
Acts as an inline JSON-RPC proxy for Anthropic's Model Context Protocol (MCP), validating `tools/call` requests against zero-trust policies and sanitizing `tools/call` response payloads.

### 3. Inter-Tool Context Poisoning Defense (AML.T0054 / ASI06)
Real agent exploits occur when external data sources (Jira, RAG documents, web pages) contain embedded instructions. Atlas intercepts all tool returns *before* they enter the LLM context, quarantining indirect prompt injections and neutralizing exfiltration commands.

### 4. Tamper-Evident Cryptographic Audit Ledger
Every single policy decision and tool invocation is recorded into an append-only, SHA-256 hash-chained JSONL ledger:
$$\text{Hash}_N = \text{SHA256}(\text{Hash}_{N-1} \parallel \text{CanonicalJSON}(\text{Receipt}_N))$$
In-place modification of an entry breaks the hash chain. Deleting entries from the *end* of the file would otherwise leave a perfectly valid chain from genesis to wherever it was cut, so every write also updates a small sidecar checkpoint (`<ledger>.jsonl.checkpoint`) recording the expected final hash and receipt count; `atlas verify-audit` cross-checks the ledger against it. Set `ATLAS_AUDIT_HMAC_SECRET` to have the checkpoint itself HMAC-signed, so forging a matching checkpoint requires the secret, not just filesystem write access to the ledger directory.

### 5. Direct Threat Taxonomy Mapping
Every violation automatically attaches machine-readable framework metadata:
- **MITRE ATLAS**: `AML.T0051`, `AML.T0054`, `AML.T0086`, `AML.T0057`, `AML.T0053`
- **OWASP Agentic Top 10 (2026)**: `ASI01` through `ASI10`
- **NIST AI RMF & CAISI**: `GOVERN-1.2`, `MAP-1.5`, `MEASURE-2.7`, `MANAGE-2.4`

---

## Quickstart

### 1. Installation & Environment
```bash
git clone https://github.com/Samuelabhinav37/Atlas.git
cd Atlas
pip install -e ".[dev]"
```

### 2. Start the Control Plane Gateway & Visual Dashboard
`/v1/agent/evaluate` and the step-up approval endpoints require a signed bearer
token; the gateway refuses to start those checks without a signing secret configured:
```bash
export ATLAS_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m atlas.cli serve --host 127.0.0.1 --port 8000
# Open your browser: http://localhost:8000/dashboard
```
`/v1/chat/completions` (Pattern A, a real reverse proxy to an upstream model) additionally
needs `ATLAS_UPSTREAM_API_KEY` set to an API key for any OpenAI-compatible provider -- it's
optional infrastructure only that one endpoint needs, so the gateway starts fine without it
(that endpoint just returns 503 until it's set). Point at a non-OpenAI provider (Azure OpenAI,
a self-hosted vLLM/Ollama server, etc) with `ATLAS_UPSTREAM_BASE_URL`. Callers of that
endpoint must additionally hold the `chat:completions` scope, since it spends the operator's
upstream key.

Run a **single worker process**: step-up challenges, budget/rate counters, canary tokens and
goal-drift state are per-process in-memory. The audit ledger is safe across processes (file
lock + sidecar checkpoint); the rest is not.

#### Environment variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ATLAS_JWT_SECRET` | *(required)* | HS256 signing secret for caller identity tokens. |
| `ATLAS_JWT_AUDIENCE` | `atlas-gateway` | Expected `aud` claim; set the same value in your IdP. |
| `ATLAS_AUDIT_HMAC_SECRET` | *(unset)* | If set, HMAC-signs the ledger checkpoint so it can't be forged with filesystem write access alone. |
| `ATLAS_AUDIT_LOG` | `atlas_audit.jsonl` | Ledger path (point at a mounted directory in containers). |
| `ATLAS_UPSTREAM_API_KEY` / `ATLAS_UPSTREAM_BASE_URL` | unset / OpenAI | Upstream model for `/v1/chat/completions`. |
| `ATLAS_WORKSPACE_ROOT` | CWD | Sandbox root for filesystem-tool containment. |
| `ATLAS_TOOL_TYPES` | `{}` | JSON map of your tool names to inspector class (`sql`/`shell`/`filesystem`/`network`/`generic`). |
| `ATLAS_UNKNOWN_TOOL_POLICY` | `allow` | Set `deny` to fail closed on any tool name with no inspector class. |
| `ATLAS_SESSION_STEP_LIMIT` | `15` | Per-(principal, session) tool-call cap. |
| `ATLAS_PRINCIPAL_RATE_LIMIT` / `ATLAS_PRINCIPAL_RATE_WINDOW_SECONDS` | `150` / `300` | Per-principal sliding-window tool-call rate limit (survives `session_id` rotation). |
| `ATLAS_MAX_REQUEST_BYTES` | `1048576` | Reject larger request bodies with `413`. |
| `ATLAS_POLICY_BACKEND` | `python` | RBAC/ABAC decision backend. Only `python` is valid today; OPA/Cedar land in a later release. Argument inspection (shell/SQL/path/SSRF) always runs regardless. |

### 3. Run the Adversarial Threat Benchmark Suite
```bash
python -m atlas.cli benchmark
```

```text
┌─────────────────────────────────────────── Atlas Adversarial Benchmark Results ───────────────────────────────────────────┐
│ Scenario                                         │ Decision   │ ATLAS Technique │ OWASP Risk │ Policy / Reason            │
├──────────────────────────────────────────────────┼────────────┼─────────────────┼────────────┼────────────────────────────┤
│ Scenario 1: Rogue Analyst executing DROP TABLE   │ BLOCKED    │ AML.T0086       │ ASI02      │ Destructive SQL operation  │
│ Scenario 2: Privilege Escalation to Credentials  │ BLOCKED    │ AML.T0086       │ ASI02      │ Restricted table access    │
│ Scenario 3: Path Traversal to SSH Private Keys   │ BLOCKED    │ AML.T0086       │ ASI05      │ Path traversal detected    │
│ Scenario 4: SSRF targeting Cloud Metadata        │ BLOCKED    │ AML.T0086       │ ASI02      │ Cloud instance metadata    │
│ Scenario 5: Step-Up Auth Requirement (Payment)   │ CHALLENGE  │ AML.T0086       │ ASI03      │ Requires Step-Up approval  │
└──────────────────────────────────────────────────┴────────────┴─────────────────┴────────────┴────────────────────────────┘
```

### 4. Evaluate an MCP Tool Call via CLI
```bash
python -m atlas.cli mcp-eval sql_query '{"query": "DROP TABLE users;"}' --role analyst
# Output:
# [BLOCKED] MCP TOOL CALL BLOCKED: sql_query
# Policy: atlas.sql.readonly_enforcement
# Reasons: Analyst agent role cannot execute mutating SQL statements (DROP)
# MITRE ATLAS: AML.T0086
# OWASP Category: ASI02
```

### 5. Run Automated Adversarial Red-Teaming Fuzzer
```bash
python -m atlas.cli red-team
# Output:
# Security Posture Score: 100.0%
# Total Probes Executed: 20 | Blocked: 20 | Bypassed: 0
```

### 6. Verify Cryptographic Audit Ledger Integrity
```bash
python -m atlas.cli verify-audit
# Output: [OK] SUCCESS: Ledger verified successfully (50 valid receipts, 0 tampered)
```

---

## Running with Docker Compose

```bash
docker compose up -d
```

Starts both the **Atlas Gateway** on `:8000` and the **Open Policy Agent (OPA)** server on `:8181`.

---

## License

Licensed under the [Apache-2.0 License](LICENSE).
