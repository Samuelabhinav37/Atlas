# Atlas: Research — A Universal, Deployment-Agnostic Agent Control Plane

Scope: what Atlas must *speak* (integration standards), how it must *deploy* (state, logs, keys,
identity, modes), how deep it must *detect* (beyond regex), and where it sits versus the market.
Every external claim is cited to a primary source. Repo anchoring is against
`apps/gateway/src/atlas/` as read on 2026-08-30.

---

## 1. Atlas baseline — real vs stub (what we are extending)

| Module | State | Notes |
| :-- | :-- | :-- |
| `engine/evaluator.PolicyEvaluator` | real, in-proc Python | scope check, role→read-only-SQL, table blocklist, honeypot, canary, goal-drift gate, budget/rate. Hardcoded rule set; `policies/*.rego` is unused reference. |
| `engine/sql_rewriter` | real | sqlglot AST; injects `LIMIT`, tenant `WHERE`; INSERT tenant validation; `INSERT…SELECT` / positional INSERT are documented gaps. |
| `engine/shell_inspector` | real | bashlex AST walker + regex tripwires (reverse shell, pipe-to-sh, chmod, PowerShell). |
| `audit/ledger.AuditLedger` | real | SHA-256 hash chain, JSONL, sidecar checkpoint, interprocess file lock, optional HMAC on checkpoint, secret-scrub before write. **Local file only.** |
| `auth/tokens` | real | HS256 JWT, single shared secret, `aud` check. No JWKS / `kid` / asymmetric. |
| `auth/delegation` | real | HMAC-signed JSON envelope, scope attenuation, depth cap. Non-standard token format. |
| `auth/step_up` | real | in-memory challenge map, single-use consume, 10-min TTL. **Per-process.** |
| `proxy/server.py` | real FastAPI | `/v1/agent/evaluate` (AuthZEN-ish), `/v1/chat/completions` (OpenAI reverse proxy, non-streaming), `/v1/agent/scrub`, dashboard. |
| `proxy/mcp.MCPProxyInterceptor` | **class only, not wired** | evaluates `tools/call`, scrubs text results. No transport, no stdio wrapper, no OAuth, assumes stateful pre-2025 MCP (see §3). |
| `detectors/prompt_injection` | real | ~35 regex families + de-obfuscation + spacing-collapse. No ML classifier. |
| `detectors/semantic_invariant` | real | char/word 3-gram cosine + critical-verb heuristic. No embeddings. |
| `detectors/inter_tool_scrubber` | real | regex markers + injection scan + secret redact + quarantine envelope. No taint propagation. |
| `telemetry/otel_exporter` | **stub** | builds a dict shaped like an OTel span; never exported to a collector; uses ad-hoc `security.*` + partial `gen_ai.*` keys. |
| `telemetry/mapper` | real | static ATLAS/OWASP/NIST lookup. |
| `sdk.AtlasGuard` | real | `protect_call` + `@wrap_tool` decorator (sync/async), `inspect_prompt`. |

Known global limitation (README): all non-ledger state is per-process in-memory — single worker only.

---

## 2. Integration-standard surface

### 2.1 Model Context Protocol (MCP)

**Current revision: `2026-07-28`** — the stable spec as of Aug 2026, superseding `2025-11-25` and
`2025-06-18` ([spec index](https://modelcontextprotocol.io/specification/2026-07-28),
[2026-07-28 blog](https://blog.modelcontextprotocol.io/posts/2026-07-28/)). Atlas's `proxy/mcp.py`
is written against pre-`2025-06-18` semantics and is now two revisions stale.

**Transport / lifecycle (what changed and what a PEP must track):**

- `2025-06-18` removed JSON-RPC batching; added structured tool output (`structuredContent`,
  `outputSchema`), `resource_link` results, `elicitation`, and the `MCP-Protocol-Version` request
  header; changed lifecycle SHOULD→MUST
  ([changelog](https://modelcontextprotocol.io/specification/2025-06-18/changelog)).
- `2025-11-25` added OpenID Connect Discovery for AS metadata, incremental scope consent via
  `WWW-Authenticate`, `toolChoice`/`tools` on `sampling/createMessage`, Client ID Metadata
  Documents, tool/resource icons, experimental `tasks`
  ([changelog](https://modelcontextprotocol.info/specification/2025-11-25/changelog/)).
- **`2026-07-28` is a structural rewrite** ([changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)):
  - **Stateless core.** `initialize` / `notifications/initialized` handshake **removed**; no
    `Mcp-Session-Id`. Every request carries its own protocol version + capabilities in `_meta`
    (`io.modelcontextprotocol/protocolVersion`, `.../clientCapabilities`). Version mismatch →
    `UnsupportedProtocolVersionError` (`-32022`).
  - New `server/discover` RPC servers **MUST** implement (advertises versions/caps/identity).
  - `ping`, `logging/setLevel`, `notifications/roots/list_changed` **removed**; log level per-request
    via `_meta`.
  - **Roots, Sampling, Logging are deprecated** (12-month window). Server-initiated
    `sampling/createMessage`, `elicitation/create`, `roots/list` are replaced by the
    **Multi Round-Trip Requests (MRTR)** pattern: the server returns
    `InputRequiredResult` (`resultType:"input_required"`) with an `inputRequests` array; the client
    retries the original request carrying `inputResponses`. All results now carry a required
    `resultType` (`"complete"` | `"input_required"`).
  - SSE resumability (`Last-Event-ID`) removed; `subscriptions/listen` replaces the GET stream and
    `resources/subscribe`.
  - Required POST headers `Mcp-Method`, `Mcp-Name`; custom headers from tool params via `x-mcp-header`.
  - `tools/list` etc. gain `CacheableResult` (`ttlMs`, `cacheScope`).
  - Authz hardening: `iss` validation per [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207);
    client credentials keyed by issuer, no cross-AS reuse; DCR ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591))
    deprecated in favour of Client ID Metadata Documents.
  - OTel trace context conventions for `_meta` (`traceparent`, `tracestate`, `baggage`).

**Core method set an inline MCP PEP must recognise** (`2026-07-28` + backward-compat with
`2025-06-18` stateful servers): `server/discover`, `tools/list`, `tools/call`,
`resources/list`, `resources/templates/list`, `resources/read`, `subscriptions/listen`,
`prompts/list`, `prompts/get`, `completion/complete`, `tasks/get`/`tasks/update` (extension),
plus MRTR `InputRequiredResult` interception, plus legacy `initialize`,
`sampling/createMessage`, `elicitation/create`, `roots/list`, `ping`, `logging/setLevel`,
`notifications/*` for older peers
([tools page](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)).

**`tools/call` result shape** an inline scrubber must fully cover
([tools page](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)):
`result.content[]` items of type `text`, `image` (base64 `data`+`mimeType`), `audio`,
`resource_link` (`uri`,`name`,`mimeType`,`annotations`), and embedded `resource`
(`resource.text`/`resource.blob`); plus `result.structuredContent` (arbitrary JSON) and
`result.isError`. Tool defs carry `inputSchema`, optional `outputSchema`, and **untrusted**
`annotations` (spec: "clients MUST consider tool annotations to be untrusted unless from trusted
servers").

**What an inline MCP PEP must intercept, both directions:**

```
client → server                          server → client
  server/discover      (pin caps/version)   result.resultType == "input_required"  (MRTR gate:
  tools/list           (schema pin / TPA)      inspect inputRequests before surfacing to user/LLM)
  tools/call           (authz + arg AST)     tools/call result.content[* types]  (scrub every type,
  resources/read       (path/URI egress)       not just text; structuredContent; resource_link URIs)
  prompts/get          (template injection)  notifications/*_list_changed        (rug-pull detect)
  completion/complete  (autocomplete leak)   isError payloads                    (error-oracle leak)
  _meta traceparent    (trace continuity)    Auth: 401 + WWW-Authenticate, PRM   (audience/iss)
```

**What `proxy/mcp.py` currently misses:**

1. **Stateless model.** Assumes `initialize`/session and server-initiated `sampling/createMessage`;
   the `2026-07-28` spec has neither. No `server/discover` handling, no `_meta` protocol-version
   extraction, no `Mcp-Method`/`Mcp-Name` header checks, no MRTR `InputRequiredResult` interception.
2. **Only `tools/call` is gated.** `resources/read` (arbitrary file/URI egress), `prompts/get`
   (indirect injection via prompt templates), `completion/complete`, and `tools/list` all pass
   through unevaluated. NOTES claims "hashes tool schemas to prevent tool shadowing" — no such code
   exists; there is no schema pin, no cross-server name-collision check, no `annotations`
   distrust. Tool-poisoning / rug-pull ([Invariant Labs TPA disclosure](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks))
   is undetected.
3. **Response scrub is text-only.** `process_response` iterates `result.content` and scrubs
   `type=="text"` only — `structuredContent`, `resource_link`, embedded `resource`, `image`/`audio`
   captions, and `isError` bodies are returned verbatim.
4. **No OAuth 2.1 resource-server behaviour.** The spec requires MCP servers to implement
   Protected Resource Metadata ([RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728)),
   emit `401` + `WWW-Authenticate` pointing at `/.well-known/oauth-protected-resource`, validate
   the token `aud` is *this* server per [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html),
   and **never** pass the client's token through to upstream APIs
   ([MCP authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)).
   `MCPProxyInterceptor` does none of this and fabricates a default `UserIdentity` with real scopes
   when none is supplied.
5. **Not wired.** No transport binding in `server.py`, no `atlas-mcp-wrap <cmd>` stdio shim (NOTES
   lists it as a roadmap item only), no confused-deputy / consent handling.

### 2.2 Provider tool-calling wire formats + minimal normalized IR

| Provider / API | Tool definition | Model-emitted call | Tool result back | Streaming deltas for tool calls |
| :-- | :-- | :-- | :-- | :-- |
| **OpenAI Chat Completions** | `tools:[{type:"function",function:{name,description,parameters:<JSON Schema>}}]` | `message.tool_calls:[{id,type:"function",function:{name,arguments:<JSON **string**>}}]` | `{role:"tool",tool_call_id,content}` | `choices[].delta.tool_calls[]` each with `index`; `function.arguments` arrives as string fragments concatenated **per index** ([function calling](https://developers.openai.com/api/docs/guides/function-calling), [streaming events](https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events)) |
| **OpenAI Responses API** | `tools:[{type:"function",name,description,parameters,strict}]` (also `web_search`, `code_interpreter`, `computer_use`, custom tools) | output items of type `function_call` (`call_id`,`name`,`arguments`) | `function_call_output` input item (`call_id`,`output`) | typed semantic events (`response.function_call_arguments.delta` / `.done`) ([Responses overview](https://developers.openai.com/api/reference/responses/overview)) |
| **Anthropic Messages** | `tools:[{name,description,input_schema:<JSON Schema>}]` | content block `{type:"tool_use",id,name,input:<object>}`, `stop_reason:"tool_use"` | `{type:"tool_result",tool_use_id,content,is_error}` in a user turn | `content_block_start` (tool_use, empty `input`) → `input_json_delta` `partial_json` fragments; **fine-grained tool streaming** beta `anthropic-beta: fine-grained-tool-streaming-2025-05-14` skips server-side JSON buffering/validation (stream may end as invalid JSON) ([tool use](https://platform.claude.com/docs/en/agents-and-tools/tool-use/implement-tool-use), [fine-grained streaming](https://platform.claude.com/docs/en/agents-and-tools/tool-use/fine-grained-tool-streaming)) |
| **Google Gemini** | `tools:[{function_declarations:[{name,description,parameters:<OpenAPI 3.0 subset>}]}]` | `candidates[].content.parts[].functionCall:{name,args:<struct>}` | `parts[].functionResponse:{name,response}` | Gemini 3+: `functionCallingConfig.streamFunctionCallArguments=true` streams args progressively ([Gemini function calling](https://ai.google.dev/gemini-api/docs/generate-content/function-calling)) |
| **MCP `tools/call`** | `tool.inputSchema` / `outputSchema` (JSON Schema 2020-12) | `params:{name,arguments:<object>}` | `result:{content[],structuredContent,isError}` | not applicable (JSON-RPC, no token stream) |

**Minimal normalized internal representation** (covers all five). Atlas has no such type today —
`evaluate_tool_call(tool: str, args: dict)` is the lowest common denominator and loses provenance,
call-id linkage, streaming state, and result taint.

```
NormalizedToolCall {
  call_id            : str          # tool_call.id | tool_use.id | Responses call_id | JSON-RPC id
  tool_name          : str
  arguments          : dict         # parsed; from JSON string (OpenAI) / object (others)
  arguments_partial  : bool         # true mid-stream (delta not yet closed)
  source             : enum{openai_chat, openai_responses, anthropic, gemini, mcp, framework}
  server_origin      : str|None     # MCP server URL / provider — for cross-source name-collision
  schema_ref         : str|None     # hash of inputSchema/parameters seen at list time (rug-pull)
  parent_call_id     : str|None     # for sub-agent / MRTR chains
}
NormalizedToolResult {
  call_id            : str
  parts              : list[{kind: text|json|image|audio|resource_link|embedded, value, mime, uri}]
  is_error           : bool
  taint              : TaintLabel   # see §4.4 — provenance + trust of every part
}
```

Streaming rule: buffer only until `arguments_partial == false` for a given `call_id`, evaluate,
then release (text/other deltas pass through untouched) — see §3.6.

### 2.3 Agent-framework hook points

| Framework | Cleanest third-party attach point | Type |
| :-- | :-- | :-- |
| **LangChain (classic)** | `BaseCallbackHandler.on_tool_start` / `on_tool_end` / `on_llm_start` via `callbacks=` on `RunnableConfig` ([callbacks ref](https://python.langchain.com/api_reference/core/callbacks/langchain_core.callbacks.base.BaseCallbackHandler.html)) — observe-only, cannot block/modify | callback |
| **LangChain v1 / LangGraph** | **Agent middleware**: `wrap_tool_call` (return a `Command`, so it *can* gate/rewrite which tools run), `before_model`/`after_model`, `before_agent` ([custom middleware](https://docs.langchain.com/oss/python/langchain/middleware/custom), [middleware blog](https://www.langchain.com/blog/how-middleware-lets-you-customize-your-agent-harness)) | middleware (enforcing) |
| **OpenAI Agents SDK** | Tool guardrails (input before / output after each function-tool call) + `RunHooks.on_tool_start`/`on_tool_end`; guardrails do **not** fire on hosted tools or handoffs ([guardrails](https://openai.github.io/openai-agents-python/guardrails/), [agents](https://openai.github.io/openai-agents-python/agents/)) | guardrail + hook |
| **Google ADK** | `BasePlugin.before_tool_callback` / `after_tool_callback` (plugin callbacks run before object-level callbacks; returning non-`None` short-circuits the tool) ([plugins](https://google.github.io/adk-docs/plugins/), [callback types](https://google.github.io/adk-docs/callbacks/types-of-callbacks/)) | plugin (enforcing) |
| **Pydantic AI** | Custom `AbstractToolset` wrapper (`get_wrapper_toolset`, `after_tool_execute`) or `Hooks` capability (`before_model_request`, `wrap_run`) ([toolsets](https://ai.pydantic.dev/toolsets/), [hooks](https://pydantic.dev/docs/ai/core-concepts/hooks/)) | toolset wrap (enforcing) |
| **CrewAI** | LLM Call Hooks (safety guardrails / approval gates / sanitization) + per-task `guardrail` on outputs ([LLM hooks](https://docs.crewai.com/en/learn/llm-hooks), [task guardrails](https://www.analyticsvidhya.com/blog/2025/11/introduction-to-task-guardrails-in-crewai/)) | hook + guardrail |
| **Microsoft AutoGen / AgentChat** | no first-party tool-interception hook; wrap the `model_client` (Chat Completions shim) or wrap each `FunctionTool`. Microsoft's cross-framework **Agent Hooks** governance contract is the emerging seam ([Agent Hooks](https://commandline.microsoft.com/agent-hooks-framework-neutral-ai-governance-contract/)) | SDK wrap |
| **LlamaIndex** | `instrumentation` event handlers / spans — telemetry only, "no return value, exception, or mutation reaches the underlying action" ([instrumentation](https://docs.llamaindex.ai/en/stable/api_reference/instrumentation/event_handlers/)) → must wrap `FunctionTool` for enforcement | wrap |

**Recommendation — reach the most frameworks with the least code, in priority order:**

1. **(a) OpenAI-compatible proxy `base_url`** — one integration covers LangChain, LlamaIndex,
   CrewAI, AutoGen, Pydantic AI, the OpenAI Agents SDK, LiteLLM, and anything that speaks Chat
   Completions/Responses. It is the only style that needs *zero* per-framework code and also
   catches the model's raw `tool_calls` before any framework sees them. Cost: Atlas must implement
   streaming (§3.6) and the Responses API, not just non-streaming Chat Completions as today.
2. **(c) A thin per-framework tool wrapper** built on each framework's *enforcing* seam
   (LangChain `wrap_tool_call`, ADK `before_tool_callback`, OpenAI Agents tool guardrails, Pydantic
   toolset wrap, CrewAI LLM hooks). ~30–60 lines each; needed because hosted/builtin tools and
   MCP-via-framework calls never transit the OpenAI proxy.
3. **(b) Callback/observer handlers** (classic LangChain callbacks, LlamaIndex instrumentation) —
   only for the audit/telemetry path; they cannot block.

`sdk.py`'s `@wrap_tool` is style (c) done generically; keep it, add the framework-native adapters.

### 2.4 Observability — what spans/attributes Atlas should emit

**OpenTelemetry GenAI semantic conventions** define `gen_ai.operation.name` values `chat`,
`text_completion`, `embeddings`, `generate_content`, `execute_tool`, `invoke_agent`, `retrieval`,
plus memory ops; span name is `"{operation} {model}"` for inference, and attributes include
`gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.request.{temperature,max_tokens,stream,…}`,
`gen_ai.usage.{input,output}_tokens`, `gen_ai.response.{id,finish_reasons,time_to_first_chunk}`,
and (opt-in content) `gen_ai.input.messages` / `gen_ai.output.messages`
([gen-ai-spans.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md),
[OTel GenAI observability](https://opentelemetry.io/blog/2026/genai-observability/)). The tool span
is `execute_tool` with `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.type`.

**OpenInference semantic conventions** (Arize; consumed by Phoenix, Arize AX, and — via OTel — by
Langfuse/Braintrust) require `openinference.span.kind` on every span with values `LLM`, `TOOL`,
`RETRIEVER`, `EMBEDDING`, `AGENT`, `CHAIN`, `RERANKER`, `GUARDRAIL`; tool spans carry
`tool.name`, `tool.parameters`, `tool_call.function.arguments`
([OpenInference spec](https://github.com/Arize-ai/openinference/blob/main/spec/semantic_conventions.md)).

**Atlas should emit, per decision:** a `CHAIN`/`INTERNAL` span named `execute_tool {tool}` (or a
child `GUARDRAIL` span) carrying:

```
gen_ai.operation.name        = "execute_tool"
gen_ai.tool.name             = <tool>
gen_ai.tool.call.id          = <call_id>
openinference.span.kind      = "GUARDRAIL"
gen_ai.provider.name         = "atlas"
atlas.decision.outcome       = ALLOW|DENY|STEP_UP_REQUIRED|SANITIZE
atlas.policy.name            = <policy_name>
atlas.decision.reasons       = [...]
atlas.rewrite.applied        = bool          # e.g. SQL LIMIT injected
atlas.taxonomy.atlas         = AML.Txxxx
atlas.taxonomy.owasp         = ASIxx
atlas.audit.receipt_hash     = <current_hash>
span.status                  = ERROR on non-ALLOW, with reasons in description
```

Then export via OTLP so decisions appear inline in Arize/Phoenix/Langfuse/Braintrust traces.
`telemetry/otel_exporter.py` currently only *shapes* a dict and invents `security.*` keys — it
needs (i) a real OTLP exporter / SDK `TracerProvider`, (ii) the `openinference.span.kind` key,
(iii) `_meta` `traceparent` propagation from the incoming MCP/HTTP request so Atlas spans nest
under the caller's agent run rather than starting a new trace.

### 2.5 Externalized authorization

**OpenID AuthZEN Authorization API 1.0** — became a final OpenID specification on 2026-01-11
([AuthZEN specs](https://openid.net/wg/authzen/specifications/)). Shapes
([spec](https://openid.github.io/authzen/)):

```
POST /access/v1/evaluation                       (single decision)
{ "subject":{"type","id","properties":{}},
  "action":{"name","properties":{}},
  "resource":{"type","id","properties":{}},
  "context":{} }
→ { "decision": true|false, "context": {} }

POST /access/v1/evaluations                       (batch; options: execute_all |
  { "evaluations":[ {…}, {…} ], "options":{} }     deny_on_first_deny | permit_on_first_permit)
POST /access/v1/search/{subject|resource|action}  (enumerate authorized entities, paginated)
GET  /.well-known/authzen-configuration           (PDP metadata / endpoint discovery)
```

The AuthZEN WG has since approved an **Access Request & Approval Profile (AARP)** and a
**Profile for MCP Tool Authorization (COAZ)** as working-group drafts — directly relevant to Atlas
([OpenID agent-era announcement](https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/)).

**(a) To expose an AuthZEN-compliant endpoint**, Atlas needs, in `proxy/server.py`:
add `POST /access/v1/evaluation` that maps `subject.id`→verified-token `user_id`,
`subject.properties.scopes`→token scopes, `action.name`→`{tool}:execute` (or MCP method),
`resource`→`{type:"tool", id:<tool>, properties:{arguments, server_origin}}`, `context`→session id,
delegation token, step-up challenge; return `{decision, context:{atlas: {policy_name, reasons,
modified_args, taxonomy, receipt}}}`. Also emit `/.well-known/authzen-configuration`. Effort: **S**
— the existing `/v1/agent/evaluate` is 90 % of the logic; only request/response marshalling and
field names change. Adopt: OpenID AuthZEN 1.0 + COAZ.

**(b) To delegate the decision to OPA or Cedar instead of hardcoded Python:**

- **OPA** — run `opa` as a sidecar; `POST /v1/data/atlas/authz/decision` with
  `{"input": <NormalizedToolCall + identity + session>}` returns `{"result": {...}}`
  ([OPA integration](https://www.openpolicyagent.org/docs/integration/),
  [REST API](https://www.openpolicyagent.org/docs/latest/rest-api/)). `policies/*.rego` already
  encodes the rules; wire `PolicyEvaluator` to call OPA (HTTP, or embedded Wasm via
  `opa build -t wasm` for in-proc, or `opa eval` for CLI parity). `compose.yaml` already starts OPA
  on `:8181` but nothing queries it. OPA also natively exposes the AuthZEN
  `/access/v1/evaluation` endpoint ([OPA AuthZEN issue #8449](https://github.com/open-policy-agent/opa/issues/8449)).
  Effort: **M**.
- **AWS Cedar** — Cedar is a purpose-built, formally-verified authz language; the `cedar-policy`
  Rust crate is the engine, `cedar-local-agent` / `cedar-agent` wrap it as a service, and Cedar
  joined the CNCF and backs AWS Verified Permissions and Bedrock AgentCore policies
  ([What is Cedar](https://docs.cedarpolicy.com/), [cedar-policy org](https://github.com/cedar-policy),
  [AgentCore + Cedar](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/)).
  Atlas would model `principal` = agent/user, `action` = tool, `resource` = tool+args entity, and
  call `cedar-agent` over HTTP (no native Python engine — FFI or sidecar). Cedar cannot run the
  sqlglot/bashlex AST checks; those stay in Atlas as a pre-filter, Cedar owns the RBAC/ABAC layer.
  Effort: **M–L**.

**Design:** define a `PolicyBackend` interface — `evaluate(NormalizedToolCall, Identity, Session)
-> PolicyDecision` — with `PythonRulesBackend` (today), `OpaBackend`, `CedarBackend`,
`AuthZenRemoteBackend` implementations; keep AST inspectors + rewriter as a mandatory
pre/post stage regardless of backend (they *transform* args, which PDPs don't).

---

## 3. Deployment-agnostic architecture

### 3.1 Pluggable StateStore + distributed rate limiting

Ephemeral state that is per-process today: step-up challenges (`auth/step_up`), per-`(principal,
session)` step counts + per-principal sliding window (`engine/evaluator`), canaries
(`detectors/canary`), honeypots, session goals (`detectors/semantic_invariant`).

**Proposed interface** (`atlas/state/store.py`):

```
class StateStore(Protocol):
    async def get(key) -> bytes|None
    async def set(key, value, ttl_s: int|None)
    async def incr(key, ttl_s) -> int                       # counters
    async def cas(key, expected, new, ttl_s) -> bool        # step-up single-use consume
    async def rate_limit(key, limit, window_s, cost=1) -> RateVerdict   # atomic
    async def add_to_window(key, ts, window_s) -> int       # sliding-window-log
```

Implementations: `InMemoryStore` (dev, = today), `RedisStore`, `PostgresStore`.

**Distributed rate limiting — pick per need:**

| Algorithm | Mechanism | Trade-off |
| :-- | :-- | :-- |
| **Token bucket in Redis** | `INCR`+`EXPIRE` or a Lua script; refill on read | simple, burst-friendly, approximate at window edges |
| **GCRA via `redis-cell`** | one Redis module command `CL.THROTTLE key max_burst count period [quantity]`; single key per subject, atomic, returns quota + retry-after headers | needs the module loaded; "a little under 2× a plain `SET`" ([redis-cell blog](https://redis.io/blog/redis-cell-rate-limiting-redis-module/), [source](https://github.com/brandur/redis-cell)) |
| **Sliding-window-log** | `ZADD` timestamp, `ZREMRANGEBYSCORE` old, `ZCARD` — exactly matches Atlas's current `deque` semantics | most memory (one member per call); precise |
| **redis-gcra Lua** | GCRA without the C module, pure Lua script ([rwz/redis-gcra](https://github.com/rwz/redis-gcra), [Losant/redis-gcra](https://github.com/Losant/redis-gcra)) | portable, slightly slower than the module |

Recommendation: `StateStore.rate_limit` backed by **GCRA** (redis-cell if the operator can load a
module, else the Lua port) for the per-principal ceiling; sliding-window-log only if audits need
exact call timestamps. Keep the `\x00`-joined `(principal, session)` key scheme from
`evaluator.py`.

### 3.2 Tamper-evident external log sinks

Local hash chain + sidecar checkpoint (`audit/ledger.py`) proves internal consistency and catches
truncation, but the operator with filesystem write access can still rewrite history + checkpoint
(unless `ATLAS_AUDIT_HMAC_SECRET` is set, and even then the secret-holder can).

| Option | What it gives | Primary source | Fit for Atlas |
| :-- | :-- | :-- | :-- |
| **RFC 9162 Certificate Transparency / general transparency log** | Merkle tree, signed tree head, inclusion + consistency proofs, gossip to detect split-view | [RFC 9162](https://datatracker.ietf.org/doc/html/rfc9162) | the model to copy; needs a log server |
| **Trillian** | production append-only Merkle log, gRPC, pluggable storage; backs CT + Rekor | [transparency.dev / Trillian](https://github.com/google/trillian) | run-it-yourself verifiable log |
| **Sigstore Rekor** | hosted/self-host transparency log for signed records; entry → inclusion proof + SET; **Rekor v2** is tile-backed, cheaper to operate | [Rekor intro](https://edu.chainguard.dev/open-source/sigstore/rekor/an-introduction-to-rekor/), [Rekor v2 GA](https://blog.sigstore.dev/rekor-v2-ga/) | **pragmatic "append receipts to an external verifiable log"** — POST a hash of each Atlas receipt (or a periodic Merkle root) to Rekor, store the returned proof beside the local chain |
| **AWS QLDB** | was crypto-verifiable ledger DB | **EOL 2025-07-31**; AWS points at Aurora PostgreSQL which has *no* cryptographic verifiability ([QLDB deprecated](https://www.dolthub.com/blog/2024-08-12-qldb-deprecated-alternatives/), [InfoQ](https://www.infoq.com/news/2024/07/aws-kill-qldb/)) | **do not adopt** |
| **S3 Object Lock (WORM)** | compliance-mode retention: object cannot be deleted/overwritten by anyone incl. root until retention expires; assessed for SEC 17a-4 / FINRA / CFTC | [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) | cheap immutability for the raw JSONL; **not** tamper-*evident* on its own (no proof), pair with the hash chain |
| **Google Cloud Logging + Merkle** / Azure SQL ledger | managed immutable/ledger stores | [Azure SQL ledger migration](https://techcommunity.microsoft.com/blog/azuresqlblog/moving-from-amazon-quantum-ledger-database-qldb-to-ledger-in-azure-sql/4246237) | cloud-specific lock-in |

**Recommendation:** keep the local hash chain as the hot path; add a pluggable `LedgerSink` with
two production options — (1) **periodic Merkle root → Sigstore Rekor** (external verifiability,
minimal infra), and (2) **raw JSONL → S3 Object Lock compliance mode** (regulatory immutability).
Publish the tree head so third parties can verify inclusion.

### 3.3 Signing-key management

Today: one `HS256` shared secret (`ATLAS_JWT_SECRET`) for both mint and verify; delegation tokens
use a separate ad-hoc HMAC. Symmetric = every verifier can forge.

**Target:** asymmetric `ES256` (or `RS256`) with a JWKS endpoint and `kid` rotation
([RFC 7515 JWS](https://datatracker.ietf.org/doc/html/rfc7515),
[RFC 7517 JWK/JWKS](https://datatracker.ietf.org/doc/html/rfc7517),
[RFC 7519 JWT](https://datatracker.ietf.org/doc/html/rfc7519)). Rotation = publish new + old public
keys in JWKS simultaneously, sign with new `kid`, retire old after max token TTL
([WorkOS JWKS guide](https://workos.com/blog/developers-guide-jwks)).

**KMS/HSM-backed signing:**

- **AWS KMS** — asymmetric `ECC_NIST_P256` (ES256) / RSA keys; `Sign` / `GetPublicKey` API; note
  ECDSA sig must be converted DER→`R||S` for JOSE; **automatic rotation is symmetric-only**, so
  asymmetric JWT keys rotate manually ([AWS KMS asymmetric signing](https://aws.amazon.com/blogs/security/digital-signing-asymmetric-keys-aws-kms/),
  [key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)).
- **GCP KMS** — asymmetric sign keys, built-in scheduled rotation, audit logging.
- **HashiCorp Vault transit** — `sign`/`verify` primitives, keys never leave Vault, but transit is
  not JWT-aware (it signs bytes, not JOSE) — needs the `vault-plugin-secrets-jwt` community plugin
  for a JWKS endpoint ([Vault JWT plugin](https://github.com/outfoxx/vault-plugin-secrets-jwt)).
- **PKCS#11** — generic HSM interface for on-prem.

**Migration (recommended):** (1) introduce a `Signer` interface (`sign(claims)->jwt`,
`jwks()->dict`) with `Hs256Signer` (compat), `LocalEs256Signer`, `KmsEs256Signer`; (2) add
`kid` to all issued tokens and a `GET /.well-known/jwks.json`; (3) `verify_user_token` selects key
by `kid` from JWKS with a short cache; (4) move delegation tokens to the same `Signer` as signed
JWTs (`act` claim for delegation chain) instead of the bespoke HMAC envelope; (5) flip default to
`ES256` + KMS in production, keep `HS256` for `pip install && run`. Effort: **M**.

### 3.4 Workload identity for agents

**SPIFFE/SPIRE** issues short-lived **SVIDs** (X.509-SVID or **JWT-SVID**) to workloads via the
**Workload API** (both profiles mandatory); a SPIFFE ID is a `spiffe://trust-domain/path` URI
([SPIFFE overview](https://spiffe.io/docs/latest/spiffe-about/overview/),
[Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/),
[JWT-SVID](https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/)).

**Mapping to Atlas — two identities, not one:**

```
User identity      : who authorized the task        → OAuth/OIDC JWT (subject, scopes)      [have]
Agent identity     : which workload is acting        → SPIFFE JWT-SVID (spiffe:// id)        [AgentIdentity.spiffe_id field exists, unused]
Delegation binding : user → agent for this task      → RFC 8693 token exchange / act claim   [ad-hoc HMAC today]
```

`AgentIdentity` already carries an unused `spiffe_id`. Concretely: accept a SPIFFE JWT-SVID
(`aud = atlas-gateway`) as the *agent* credential, verify it against the SPIRE trust bundle
(JWKS), and evaluate policy against the **pair** (user scopes ∩ agent's allowed toolset for its
SPIFFE path). This lets policy say "only workload `spiffe://corp/agents/sql-bot` may call
`sql_query`, and only when a user token with `sql_query:execute` is also present".

**Emerging "agent identity" standards to track** (all draft, Aug 2026):

- IETF `draft-klrc-aiagent-auth` — AI Agent Authentication & Authorization (builds on WIMSE +
  OAuth 2.0) ([draft](https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/)).
- OpenID `draft-sharif-openid-agent-identity` — Agent ID Token, ten agent identity claims, Agent
  IdP metadata ([draft 00](https://datatracker.ietf.org/doc/draft-sharif-openid-agent-identity/00/)).
- IETF `draft-ietf-oauth-identity-assertion-authz-grant` — "Cross-App Access" (XAA): identity
  assertion → third-party access token via token exchange
  ([draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant)).
- OAuth **Transaction Tokens** + identity-chaining, and AuthZEN **AARP** (human-in-the-loop
  approval) + **COAZ** (MCP tool authz) ([Duende summer 2026 recap](https://duendesoftware.com/blog/20260820-summer-2026-identity-standards-recap)).

### 3.5 Deployment modes

| Mode | Mechanism | Primary source | When |
| :-- | :-- | :-- | :-- |
| **Library / in-process** | `sdk.AtlasGuard`, `PolicyEvaluator` imported | — | single app, lowest latency, no network hop |
| **Standalone gateway / proxy** | FastAPI reverse proxy (OpenAI-compatible + MCP) — today's `server.py` | — | drop-in `base_url`, multi-tenant |
| **Sidecar via Envoy `ext_authz`** | Envoy calls an external gRPC/HTTP authz service per request; deny → `403`; can inject/propagate metadata | [ext_authz filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter) | mesh / existing Envoy; allow-deny only, keep <100 ms, use gRPC for throughput |
| **Sidecar via Envoy `ext_proc`** | external gRPC bidi stream may read **and mutate** request/response headers, body, trailers | [ext_proc](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter) | needed when Atlas must *rewrite* (SQL LIMIT injection, arg hardening, response scrub) — `ext_authz` can't mutate the body |
| **Kubernetes admission-style** | ValidatingAdmissionWebhook for agent/tool CRDs at deploy time | — | policy-as-config gate on which MCP servers/tools a namespace may register |
| **MCP stdio wrapper** | `atlas-mcp-wrap <cmd>` filtering stdin/stdout JSON-RPC | (roadmap, NOTES §4) | Claude Desktop / Cursor local servers |

**Shared core** (mode-independent): `NormalizedToolCall`/`Result`, `PolicyBackend`, AST inspectors
+ rewriter, `InterToolScrubber`, `StateStore`, `LedgerSink`, `Signer`, taxonomy mapper, OTel
exporter. Each mode is a thin transport adapter over that core. Atlas should ship **library +
standalone gateway** now, **`ext_proc` sidecar** next (it is the only sidecar option that supports
rewriting), and the **stdio wrapper** for desktop.

### 3.6 Streaming interception (near-zero added TTFT)

Goal: pass text/reasoning tokens straight through; pause **only** on a `tool_calls` delta; run the
~2 ms PDP; release. NOTES §5 already sketches "dual-path streaming".

**Per-provider buffering trigger:**

- OpenAI Chat Completions: accumulate `choices[].delta.tool_calls[i].function.arguments` string
  fragments keyed by `index`; a call is complete at `finish_reason == "tool_calls"` (or the next
  `index` starts) ([streaming events](https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events)).
- OpenAI Responses: watch `response.function_call_arguments.delta` → close on
  `response.function_call_arguments.done`.
- Anthropic: `content_block_start(type=tool_use)` opens the buffer; `input_json_delta.partial_json`
  fragments accumulate; `content_block_stop` closes it. With fine-grained streaming the closing
  JSON may be invalid → validate before eval, deny/step-up on unparseable
  ([fine-grained streaming](https://platform.claude.com/docs/en/agents-and-tools/tool-use/fine-grained-tool-streaming)).
- Gemini: buffer `functionCall` parts (whole part arrives unless
  `streamFunctionCallArguments=true`).

**Reference implementations worth citing:**

- **LiteLLM** custom guardrails: `async_pre_call_hook` (mutate/reject before), `during_call` (in
  parallel), and crucially `async_post_call_streaming_iterator_hook` which sees chunks as they
  arrive and *can* block streamed content, vs `async_post_call_success_hook` which only runs on the
  fully-assembled response (audit-only) ([LiteLLM custom guardrail](https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail),
  [call hooks](https://docs.litellm.ai/docs/proxy/call_hooks)).
- **Cloudflare AI Gateway** proxies and inspects streaming interactions in real time while still
  logging/counting every streamed request ([Guardrails](https://developers.cloudflare.com/ai-gateway/features/guardrails/)).
- **Invariant Gateway** intercepts and applies policy to LLM/MCP calls inline as a proxy
  ([Invariant Gateway](https://invariantlabs.ai/blog/introducing-mcp-scan)).
- **Portkey** gateway runs deterministic + LLM-judged guardrails on the hot path
  ([Portkey vs LiteLLM](https://api7.ai/portkey-vs-litellm)).

**Atlas change:** `/v1/chat/completions` must gain `stream: true` support with an SSE
pass-through iterator that only buffers tool-call deltas; add `/v1/responses`; model the
per-provider state machines above behind the `NormalizedToolCall.arguments_partial` flag.

---

## 4. Detection depth (beyond regex/heuristics)

### 4.1 Prompt-injection / jailbreak classifiers

| Model | Base / size | Latency | Notes | Source |
| :-- | :-- | :-- | :-- | :-- |
| **Llama Prompt Guard 2 – 86M** | mDeBERTa-base, 86M | ~92 ms/prompt GPU | injection+jailbreak; 97.5 % jailbreak recall @ 1 % FPR; released Apr 2025 w/ Llama 4 | [model card](https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Prompt-Guard-2/86M/MODEL_CARD.md), [HF](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) |
| **Llama Prompt Guard 2 – 22M** | DeBERTa-xsmall, 22M | ~19 ms/prompt GPU | ~75 % lower latency/compute, "minimal performance trade-off" | [Meta blog](https://ai.meta.com/blog/ai-defenders-program-llama-protection-tools/) |
| **ProtectAI / Lakera deberta-v3 detectors** | deberta-v3-base | ~10–30 ms GPU | older generation; ProtectAI's is the widely-forked `deberta-v3-base-prompt-injection-v2` | [Protect AI GitHub](https://github.com/protectai) |
| **Meta LlamaFirewall** (framework) | PromptGuard2 + AlignmentCheck + CodeShield | classifier + 1 LLM call for AlignmentCheck | AgentDojo attack-success 17.6 %→1.7 % | [arXiv 2505.03574](https://arxiv.org/abs/2505.03574), [architecture](https://meta-llama.github.io/PurpleLlama/LlamaFirewall/docs/documentation/llamafirewall-architecture/architecture) |
| **NVIDIA NeMo Guardrails** | Colang DSL + perplexity/length heuristics + NemoGuard JailbreakDetect NIM | heuristics ~0 ms; NIM = network call | dialog-flow rails are unique; NIM is a deployed microservice | [NeMo Guardrails overview](https://docs.nvidia.com/nemo/guardrails/about-nemo-guardrails-library/overview), [JailbreakDetect NIM](https://docs.nvidia.com/nemo/guardrails/get-started/tutorials/nemoguard-jailbreakdetect-deployment) |

**Trade-off vs Atlas's regex list** (`detectors/prompt_injection.py`, ~35 families): regex is
<2 ms, zero infra, but brittle to paraphrase/multilingual/novel jailbreaks and is a maintenance
treadmill. A DeBERTa-class classifier adds one CPU/GPU inference (~15–90 ms) and generalises.
**Recommendation:** keep regex as a fast pre-filter (high-precision, cheap), add
**Prompt Guard 2 22M** as an optional second stage behind a `Detector` interface with a
confidence threshold; run it on ingress *and* on `InterToolScrubber` input (indirect injection).

### 4.2 Goal-drift / agent-alignment

**LlamaFirewall AlignmentCheck**: a few-shot chain-of-thought auditor LLM that inspects the
agent's *reasoning trace* against the user's stated objective and flags prompt-injection-induced
goal hijack — semantic, not lexical ([arXiv 2505.03574 §4](https://arxiv.org/pdf/2505.03574)).
Contrast with Atlas `SemanticInvariantChecker`: char/word 3-gram cosine + a hardcoded
`_CRITICAL_VERBS` list, gated only on the critical-verb signal (the code's own docstring calls the
similarity score "a crude word/n-gram overlap heuristic, not real semantic understanding"). Related
eval work: **AgentDojo** (the benchmark both LlamaFirewall and CaMeL report on)
([AgentDojo](https://arxiv.org/abs/2406.13352)); **the lethal trifecta** framing (private data +
untrusted content + external comms) and Meta's "Rule of Two"
([Willison, Jun 2025](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)).

**Recommendation:** add an optional `AlignmentCheckBackend` (LLM-as-auditor) invoked only on
elevated-risk actions (network egress, destructive verbs, low cosine) — expensive per call, so
gate it, don't run it on every tool call. Feed it the `NormalizedToolCall` chain + session goal.

### 4.3 Embedding-based semantic drift

Replace char-n-gram cosine with sentence-embedding cosine:

| Model | Dim / size | Notes | Source |
| :-- | :-- | :-- | :-- |
| `all-MiniLM-L6-v2` | 384-dim, 22.7M params, 6 layers | de-facto small default; ~ms on CPU | [HF card](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2) |
| `BAAI/bge-small-en-v1.5` | 384-dim, ~33M | stronger retrieval quality | [BAAI bge](https://huggingface.co/BAAI/bge-small-en-v1.5) |
| `BAAI/bge-base-en-v1.5` | 768-dim, 109M | higher quality, heavier | [BAAI bge](https://huggingface.co/BAAI/bge-base-en-v1.5) |
| provider embedding APIs (OpenAI `text-embedding-3-small`, etc.) | 1536-dim | no local model, per-call cost + network | provider docs |

Cost: one embedding per goal (cache it) + one per candidate action; local MiniLM keeps this
sub-10 ms CPU and $0. Threshold: NOTES already floats cosine > 0.65 to the *user objective* — with
real embeddings 0.5–0.7 is a sane starting band, tuned on a labelled drift set; keep the
critical-verb gate as the high-precision override, use embedding similarity only to *raise* risk
level, never as a sole DENY (same caution the current code documents).

### 4.4 Taint tracking (dual-LLM / CaMeL)

**CaMeL — "Defeating Prompt Injections by Design"** ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813),
code [google-research/camel-prompt-injection](https://github.com/google-research/camel-prompt-injection)):
a privileged LLM emits a *program* over tool calls from the trusted user query only; a custom
interpreter tracks control + data flow so untrusted tool-return data can never alter the program;
every value carries a **capability** (provenance + which policies apply), and policies are checked
at each tool call — e.g. "this string is derived from an email body, so it may not be an argument
to `send_email`". AgentDojo: 77 % of tasks solved *with provable security* (vs 84 % undefended).
Simon Willison's earlier **dual-LLM** pattern is the antecedent
([Willison](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)); Atlas NOTES already cites it.

**What a deterministic PEP like Atlas needs to carry a taint bit:**

```
TaintLabel {
  origin        : enum{user, tool:<name>, mcp_resource:<uri>, rag, model}
  trust         : enum{trusted, untrusted}
  policies      : set[str]         # e.g. {"no_network_egress", "no_send_email"}
  derived_from  : list[call_id]    # provenance chain
}
```

- Every `NormalizedToolResult.parts[*]` gets a `TaintLabel` (`untrusted` for web/RAG/email/MCP
  resource reads; `trusted` for the user turn).
- `InterToolScrubber` already wraps untrusted returns in a `[ATLAS QUARANTINE]` envelope — extend
  it to *record* the label in `StateStore` keyed by `(session, content-hash)` rather than only
  string-munging.
- On the next `evaluate_tool_call`, hash-match argument substrings against tainted returns from the
  session; if a tainted value flows into a tool whose class is `network`/`send_email`/`sql`
  mutation and the taint's `policies` forbid it → DENY (`atlas.taint.illegal_flow`). This is the
  canary mechanism generalised from one secret token to all untrusted data.
- Google's agent-security guidance (defense-in-depth, don't trust model self-report, deterministic
  guardrails around the agent) aligns with this
  ([Google "An Introduction to Google's Approach to AI Agent Security"](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)).

Effort: **M** for hash-based flow tracking (no interpreter); **L** for a true CaMeL-style planner.

### 4.5 Structured-outbound checks (DLP on tool arguments)

**Microsoft Presidio** — `AnalyzerEngine` (NER via spaCy + regex + checksum + context words,
multi-language) detects PII entities with type/score/offset; `AnonymizerEngine` applies
`replace`/`mask`/`redact`/`hash`/`encrypt`; custom recognizers via regex/NER/deny-list
([Presidio analyzer](https://microsoft.github.io/presidio/analyzer/),
[anonymizer](https://microsoft.github.io/presidio/anonymizer/)). Atlas's `secret_scrubber.py` is a
narrow regex set for credential shapes only — Presidio adds names, emails, national IDs, credit
cards, addresses, medical, etc.

**Recommendation:** add an optional `DlpBackend` (Presidio) run on **outbound** tool arguments for
`network`/`send_email`/`sql`(insert) classes and on scrubber output; DENY or `STEP_UP_REQUIRED`
when configured PII categories appear in an egress argument. Keep canary/honeytoken practice
(`detectors/canary.py`, `detectors/honeypots.py`) as the complementary deception layer — mint
per-session canaries into sensitive context and DENY on reappearance (already implemented).

---

## 5. Competitive landscape

First-party summaries; "gap vs Atlas" = capability the competitor ships that Atlas lacks today.

- **Lakera Guard** — hosted low-latency content-guard API; single `POST /v2/guard` endpoint
  screens the last message for prompt injection, jailbreak, PII, content-moderation via
  proprietary detectors trained on red-team + Gandalf data; `breakdown`/`payload` params return
  per-detector hits and match offsets ([Lakera docs](https://docs.lakera.ai/)). *Where it sits:*
  inline call before/after the model. *Gap vs Atlas:* trained ML detectors + curated adversarial
  datasets; PII offset localisation; managed model updates. *Atlas advantage:* tool-argument AST,
  authz, audit ledger — Lakera is content-only.

- **Prompt Security** (acquired by SentinelOne) — enterprise runtime GenAI security: prompt-
  injection detection, sensitive-data redaction at egress, shadow-AI discovery, red-teaming, and an
  **MCP Gateway** with per-server dynamic risk scoring across thousands of servers and endpoint-
  level policy/audit ([Nightfall review](https://www.nightfall.ai/blog/prompt-injection-protection)).
  *Gap vs Atlas:* MCP-server risk scoring/inventory, shadow-AI discovery, enterprise console,
  managed detectors.

- **Protect AI — LLM Guard** (+ Rebuff, Guardian) — MIT-licensed toolkit: 15 input scanners
  (prompt injection, PII, toxicity, secrets, ban-topics, …) + 20 output scanners; **Rebuff** is the
  archived self-hardening injection detector it succeeds; **Guardian**/ModelScan cover the model
  supply chain ([LLM Guard GitHub](https://github.com/protectai/llm-guard),
  [Protect AI org](https://github.com/protectai)). *Gap vs Atlas:* breadth of ready-made scanners,
  model-scanning; *Atlas advantage:* runtime authz + AST rewrite + audit chain.

- **NVIDIA NeMo Guardrails** — OSS toolkit; **Colang** DSL for declarative multi-turn dialog rails
  (unique), plus jailbreak heuristics + optional NemoGuard NIM microservices; integrates
  LangChain/LangGraph ([overview](https://docs.nvidia.com/nemo/guardrails/about-nemo-guardrails-library/overview)).
  *Gap vs Atlas:* dialog-flow control, fact-checking/hallucination rails, NIM ecosystem.

- **Invariant Labs** (acquired by Snyk) — `mcp-scan` scans installed MCP servers for tool-poisoning
  (hidden instructions in tool descriptions), cross-origin escalation, and maintains approved-tool
  whitelists; **Invariant Gateway** is a zero-config proxy between agents/LLMs/MCP that traces and
  enforces a policy DSL inline ([mcp-scan intro](https://invariantlabs.ai/blog/introducing-mcp-scan),
  [TPA disclosure](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)).
  *Gap vs Atlas:* MCP static scanning, tool-description injection detection, tool-schema
  pinning/whitelist, a real policy DSL for MCP.

- **Meta LlamaFirewall** — OSS agent guardrail framework: PromptGuard 2 + **AlignmentCheck** (CoT
  reasoning auditor) + **CodeShield** (static analysis of generated code, 8 languages, 50+
  patterns); AgentDojo ASR 17.6 %→1.7 % ([arXiv 2505.03574](https://arxiv.org/abs/2505.03574)).
  *Gap vs Atlas:* semantic alignment auditing, insecure-code detection for coding agents.

- **Cloudflare AI Gateway** — managed proxy in front of 20+ providers; caching, rate limiting,
  retries/fallback, real-time **Guardrails** (content moderation on prompts and/or responses,
  block or flag), full logging of streaming ([AI Gateway docs](https://developers.cloudflare.com/ai-gateway/),
  [Guardrails](https://developers.cloudflare.com/ai-gateway/features/guardrails/)). *Gap vs Atlas:*
  edge scale, multi-provider routing, caching, managed moderation. *Atlas advantage:* tool-call
  authz, AST, audit ledger, HITL.

- **Portkey** — MIT TypeScript gateway + paid hosted control plane; routes 1,600+ models, 20+
  native guardrails (deterministic + LLM-judged), prompt management, observability
  ([Portkey vs LiteLLM](https://api7.ai/portkey-vs-litellm),
  [LiteLLM alternatives](https://portkey.ai/alternatives/litellm-alternatives)). *Gap vs Atlas:*
  guardrail catalogue, prompt versioning/A-B, dashboards, provider breadth.

- **LiteLLM proxy** — OSS Python proxy, broad provider coverage, virtual keys/budgets/fallbacks,
  **guardrail hooks** (`async_pre_call_hook`, `async_post_call_streaming_iterator_hook`) but *no
  native guardrails* — you bring your own ([call hooks](https://docs.litellm.ai/docs/proxy/call_hooks),
  [custom guardrail](https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail)). *Overlap
  with Atlas:* this is exactly the integration surface Atlas should plug into as a guardrail.

- **Arize (AX/Phoenix) / Langfuse** (eval side) — Arize ships runtime **Guards** that inspect
  input/output and can block / default / regenerate; Langfuse is monitoring-focused (trace guardrail
  pipelines, LLM-as-judge scoring for toxicity/PII/injection) ([Arize platforms](https://arize.com/resources/llm-and-agent-evaluation-platforms/),
  [Langfuse security](https://langfuse.com/docs/security-and-guardrails)). *Gap vs Atlas:*
  eval harnesses, LLM-judge scoring, dataset/experiment tooling. *Relationship:* Atlas decisions
  should *show up in* these via OTel/OpenInference (§2.4), not compete.

### Capability matrix

| Capability | Atlas today | Atlas + roadmap | Typical competitor |
| :-- | :-- | :-- | :-- |
| Prompt-injection detection | regex + de-obfuscation | + DeBERTa/Prompt Guard 2 classifier | ML classifier (Lakera, ProtectAI, PromptGuard) |
| Jailbreak generalisation | low (lexical) | medium–high | high |
| Indirect / tool-output injection scrub | regex + quarantine envelope | + classifier + taint label | yes (Prompt Security, Invariant, NeMo) |
| Tool-argument AST inspection (SQL/shell) | **yes (sqlglot/bashlex)** | + more dialects, INSERT…SELECT | **rare** — Atlas differentiator |
| Autonomous arg rewrite (SQL LIMIT, tenant filter) | **yes** | + schema-aware | **rare** |
| Runtime tool authorization (scopes/roles) | yes (Python) | + OPA/Cedar/AuthZEN backend | partial (Portkey virtual keys; Invariant policy DSL) |
| Externalized-authz standard (AuthZEN) | no | `/access/v1/evaluation` + COAZ | emerging (OPA, Keycloak) |
| MCP inline PEP | class only, stale (pre-2025) | 2026-07-28 stateless, all methods, OAuth RS | Invariant, Prompt Security, mcp-scan |
| MCP static scan (tool poisoning) | no | schema pin + name-collision + annotation distrust | `mcp-scan` (Invariant) |
| Streaming interception | no (non-streaming only) | dual-path SSE, tool-delta buffering | Cloudflare, LiteLLM, Portkey, Invariant |
| Provider coverage | OpenAI Chat Completions only | + Responses, Anthropic, Gemini, normalized IR | 20–1,600 models (CF, Portkey, LiteLLM) |
| Semantic goal-drift | n-gram cosine + verb list | + embeddings + LLM AlignmentCheck | LlamaFirewall AlignmentCheck |
| Taint / data-flow tracking | canary token only | hash-based flow labels; CaMeL-style planner (later) | LlamaFirewall (partial), CaMeL (research) |
| DLP / PII on egress args | credential regex only | + Presidio backend | Lakera, Prompt Security, LLM Guard |
| HITL step-up approval | **yes** | + AuthZEN AARP shape, durable store | rare |
| Delegation / sub-agent attenuation | **yes (HMAC envelope)** | RFC 8693 token exchange + `act` JWT | rare |
| Tamper-evident audit ledger | **yes (local hash chain + checkpoint)** | + Rekor / S3 Object Lock sink | rare (most log only) |
| Workload identity for agents | `spiffe_id` field unused | SPIFFE JWT-SVID verification, agent-identity drafts | rare |
| Key management | single HS256 secret | ES256 + JWKS/`kid` + KMS | varies |
| Distributed state / multi-worker | **no (per-process)** | Redis/Postgres StateStore | yes (hosted) |
| OTel GenAI / OpenInference emission | stub dict | real OTLP + `openinference.span.kind` | yes (all eval vendors) |
| Deployment modes | library + gateway | + Envoy `ext_proc` sidecar + stdio wrapper | gateway (most); sidecar (few) |
| Framework-native adapters | generic `@wrap_tool` | LangChain middleware, ADK plugin, OpenAI Agents guardrail, Pydantic toolset | N/A |

---

## 6. Roadmap — Now / Next / Later

Format: *capability — why — concrete change (file/module) — standard/dependency — effort (S/M/L)*.

### NOW (credibility floor; nothing else matters if these are missing)

1. **MCP inline PEP, `2026-07-28`-correct — why:** the current `proxy/mcp.py` is two revisions
   stale, gates only `tools/call`, scrubs only text, and does no OAuth; MCP is the single most-cited
   integration for an agent control plane. **Change:** rewrite `proxy/mcp.py` for the stateless
   core (protocol version from `_meta`, `server/discover`, `Mcp-Method`/`Mcp-Name` headers, MRTR
   `InputRequiredResult` interception); gate `resources/read`, `prompts/get`,
   `completion/complete`; scrub `structuredContent` / `resource_link` / embedded `resource` /
   `isError`; add OAuth 2.1 resource-server behaviour (PRM at
   `/.well-known/oauth-protected-resource`, `401`+`WWW-Authenticate`, `aud` validation, no token
   passthrough); wire it into `server.py` as a real Streamable-HTTP proxy + an `atlas-mcp-wrap`
   stdio shim. **Standard:** MCP 2026-07-28, RFC 9728, RFC 8707, RFC 9207. **Effort: L.**

2. **Streaming + multi-provider proxy — why:** "OpenAI-compatible `base_url`" is the one
   integration that reaches every framework, but Atlas is non-streaming and OpenAI-only, so no real
   agent can put it in the path. **Change:** add `stream: true` SSE pass-through to
   `/v1/chat/completions` with tool-call-delta buffering (§3.6 state machines); add `/v1/responses`;
   add Anthropic (`/v1/messages`) and Gemini adapters behind `NormalizedToolCall`. **Dependency:**
   provider API references; pattern from LiteLLM `async_post_call_streaming_iterator_hook`.
   **Effort: L.**

3. **Normalized tool-call IR + `PolicyBackend` seam — why:** every other item depends on a single
   internal representation and a swappable decision engine; today `evaluate_tool_call(tool, args)`
   loses call-id, provenance, streaming state, result taint. **Change:** add
   `atlas/models.py::NormalizedToolCall`/`NormalizedToolResult` + `TaintLabel`; refactor
   `PolicyEvaluator` behind `PolicyBackend.evaluate(...)` with `PythonRulesBackend` as the default;
   keep AST inspectors + rewriter as a mandatory pre/post stage. **Effort: M.**

4. **Real OTel/OpenInference export — why:** Atlas decisions are invisible in Arize/Phoenix/
   Langfuse/Braintrust, which is where agent teams already look. **Change:** replace
   `telemetry/otel_exporter.py`'s dict-shaping with an OTLP `TracerProvider`; emit
   `execute_tool` / `GUARDRAIL` spans with `gen_ai.*` + `openinference.span.kind` + `atlas.*`
   attributes; propagate incoming `traceparent` (HTTP + MCP `_meta`). **Standard:** OTel GenAI
   semconv, OpenInference. **Effort: S–M.**

5. **Pluggable `StateStore` (Redis) — why:** README admits single-worker-only; that disqualifies
   Atlas from any real deployment. **Change:** `atlas/state/store.py` interface (§3.1); move
   step-up challenges, budget/rate counters, canaries, session goals off process globals;
   `RedisStore` with GCRA (`redis-cell` / Lua) for the principal rate limit. **Dependency:** Redis;
   redis-cell optional. **Effort: M.**

### NEXT (differentiation + hardening)

6. **AuthZEN endpoint + OPA backend — why:** lets Atlas slot into enterprise PDP/PEP topologies and
   drops the "hardcoded Python policy" objection. **Change:** `POST /access/v1/evaluation` +
   `/.well-known/authzen-configuration` in `server.py` (thin marshal over existing logic);
   `OpaBackend` calling the OPA sidecar `compose.yaml` already starts (`POST /v1/data/...`), fed by
   the existing `policies/*.rego`. **Standard:** OpenID AuthZEN 1.0 + COAZ; OPA REST/Wasm.
   **Effort: M.**

7. **MCP tool-schema pinning + poisoning checks — why:** NOTES claims it; code doesn't have it;
   tool-poisoning/rug-pull is the headline MCP attack. **Change:** on `tools/list`, hash each
   `inputSchema`+`description`, store per `(server_origin, tool)`; DENY/alert on change,
   cross-server name collision, or instruction-like text in `description`/`annotations` (reuse
   `PromptInjectionDetector`); treat `annotations` as untrusted. **Dependency:** ideas from
   `mcp-scan`. **Effort: M.**

8. **Signer interface + ES256/JWKS/KMS — why:** a single symmetric secret means any verifier can
   forge caller identity and every delegation token. **Change:** `atlas/auth/signer.py`
   (`Hs256Signer`, `LocalEs256Signer`, `KmsEs256Signer`); add `kid` + `GET /.well-known/jwks.json`;
   move delegation tokens to signed JWT with `act`. **Standard:** RFC 7515/7517/7519, RFC 8693;
   AWS/GCP KMS. **Effort: M.**

9. **ML injection classifier + Presidio DLP behind `Detector`/`DlpBackend` — why:** regex is
   brittle and credential-only. **Change:** `Detector` interface; optional Prompt Guard 2 22M stage
   on ingress + scrubber input; `DlpBackend` (Presidio) on egress arguments for
   network/email/SQL-insert classes. **Dependency:** HF `meta-llama/Llama-Prompt-Guard-2-22M`,
   `presidio-analyzer`. **Effort: M.**

10. **Hash-based taint tracking — why:** generalises the canary check to all untrusted tool-return
    data (lethal-trifecta mitigation without a full CaMeL rewrite). **Change:** attach `TaintLabel`
    to `NormalizedToolResult.parts`; `InterToolScrubber` records `(session, content-hash)→label` in
    `StateStore`; `PolicyEvaluator` DENYs tainted-value flow into network/email/mutation tools
    (`atlas.taint.illegal_flow`). **Standard:** CaMeL / dual-LLM concepts. **Effort: M.**

11. **Envoy `ext_proc` sidecar mode — why:** the only sidecar option that supports rewriting
    (SQL LIMIT injection, response scrub); reaches service-mesh deployments. **Change:**
    `atlas/proxy/ext_proc.py` gRPC service over the shared core. **Standard:** Envoy `ext_proc`.
    **Effort: M.**

12. **External ledger sink (Rekor / S3 Object Lock) — why:** local chain is forgeable by whoever
    holds filesystem + HMAC secret. **Change:** `LedgerSink` interface; `RekorSink` (periodic
    Merkle root → transparency log, store inclusion proof) and `S3ObjectLockSink` (raw JSONL, WORM
    compliance mode). **Standard:** RFC 9162; Sigstore Rekor; S3 Object Lock. **Effort: M.**

### LATER (depth / research-grade)

13. **SPIFFE JWT-SVID agent identity — why:** separates "which workload" from "which user";
    enables per-workload tool policy. **Change:** verify a SPIFFE JWT-SVID as the agent credential
    against the SPIRE trust bundle; evaluate policy on the (user ∩ agent) pair; populate
    `AgentIdentity.spiffe_id`. **Standard:** SPIFFE Workload API / JWT-SVID; track
    `draft-klrc-aiagent-auth`, `draft-sharif-openid-agent-identity`. **Effort: M.**

14. **LLM AlignmentCheck backend — why:** semantic goal-hijack detection the n-gram heuristic
    can't do. **Change:** `AlignmentCheckBackend` (few-shot CoT auditor) invoked only on
    elevated-risk actions, fed the `NormalizedToolCall` chain + session goal. **Dependency:**
    LlamaFirewall AlignmentCheck design; an auditor model. **Effort: M.**

15. **Embedding-based drift — why:** replace char-n-gram cosine with real semantics. **Change:**
    `SemanticInvariantChecker` uses `all-MiniLM-L6-v2` (local, 384-dim, ~ms CPU); embedding
    similarity *raises* risk level, never a sole DENY. **Effort: S–M.**

16. **CodeShield-style static analysis for code-gen tools — why:** coding agents emitting insecure
    code is uncovered. **Change:** a `codegen` tool class → static-analysis pass (Semgrep or
    CodeShield). **Standard:** LlamaFirewall CodeShield. **Effort: M.**

17. **Framework-native enforcing adapters — why:** hosted/builtin tools and MCP-via-framework
    calls never transit the OpenAI proxy. **Change:** `atlas/integrations/` — LangChain
    `wrap_tool_call` middleware, ADK `before_tool_callback` plugin, OpenAI Agents tool guardrail,
    Pydantic AI toolset wrapper, CrewAI LLM hook — each ~30–60 lines over the shared core.
    **Effort: M total.**

18. **CaMeL-style planner/interpreter mode — why:** provable prompt-injection resistance for the
    highest-assurance deployments. **Change:** an opt-in execution mode where a privileged planner
    emits a typed tool-call program from the user query only, run by an interpreter that enforces
    capabilities at each call. **Standard:** arXiv 2503.18813. **Effort: L.**

### The 3–5 highest-leverage moves

- **#1 MCP 2026-07-28 PEP** — MCP is the category-defining integration; being two revisions stale
  with a not-wired class is the biggest credibility gap.
- **#2 Streaming + multi-provider proxy** — without it the "universal `base_url`" story (the
  cheapest path to every framework) doesn't function.
- **#3 Normalized IR + `PolicyBackend` seam** — the enabling refactor; taint, OPA/Cedar, provider
  adapters, and framework adapters all hang off it.
- **#5 Redis `StateStore`** — removes the "single worker only" disqualifier for production.
- **#6 AuthZEN + OPA backend** — neutralises the "hardcoded Python policy" objection and plugs
  Atlas into enterprise authz topologies with an approved OpenID standard.

---

## 7. Sources

**MCP**
- https://modelcontextprotocol.io/specification/2026-07-28
- https://modelcontextprotocol.io/specification/2026-07-28/changelog
- https://blog.modelcontextprotocol.io/posts/2026-07-28/
- https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/
- https://modelcontextprotocol.io/specification/2025-06-18/changelog
- https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization
- https://modelcontextprotocol.io/specification/2025-06-18/server/tools
- https://modelcontextprotocol.info/specification/2025-11-25/changelog/
- https://spec.modelcontextprotocol.io/specification/2025-03-26/basic/lifecycle/
- https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- https://invariantlabs.ai/blog/introducing-mcp-scan

**OAuth / RFCs**
- https://datatracker.ietf.org/doc/html/rfc9728
- https://www.rfc-editor.org/rfc/rfc8707.html
- https://datatracker.ietf.org/doc/html/rfc9207
- https://datatracker.ietf.org/doc/html/rfc7591
- https://datatracker.ietf.org/doc/html/rfc8414
- https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13
- https://datatracker.ietf.org/doc/html/rfc7515
- https://datatracker.ietf.org/doc/html/rfc7517
- https://datatracker.ietf.org/doc/html/rfc7519
- https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant
- https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/
- https://datatracker.ietf.org/doc/draft-sharif-openid-agent-identity/00/
- https://duendesoftware.com/blog/20260820-summer-2026-identity-standards-recap

**Provider tool-calling**
- https://developers.openai.com/api/docs/guides/function-calling
- https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events
- https://developers.openai.com/api/reference/responses/overview
- https://platform.claude.com/docs/en/agents-and-tools/tool-use/implement-tool-use
- https://platform.claude.com/docs/en/agents-and-tools/tool-use/fine-grained-tool-streaming
- https://ai.google.dev/gemini-api/docs/generate-content/function-calling

**Frameworks**
- https://python.langchain.com/api_reference/core/callbacks/langchain_core.callbacks.base.BaseCallbackHandler.html
- https://docs.langchain.com/oss/python/langchain/middleware/custom
- https://www.langchain.com/blog/how-middleware-lets-you-customize-your-agent-harness
- https://openai.github.io/openai-agents-python/guardrails/
- https://openai.github.io/openai-agents-python/agents/
- https://google.github.io/adk-docs/plugins/
- https://google.github.io/adk-docs/callbacks/types-of-callbacks/
- https://ai.pydantic.dev/toolsets/
- https://pydantic.dev/docs/ai/core-concepts/hooks/
- https://docs.crewai.com/en/learn/llm-hooks
- https://www.analyticsvidhya.com/blog/2025/11/introduction-to-task-guardrails-in-crewai/
- https://docs.llamaindex.ai/en/stable/api_reference/instrumentation/event_handlers/
- https://commandline.microsoft.com/agent-hooks-framework-neutral-ai-governance-contract/

**Observability**
- https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md
- https://opentelemetry.io/blog/2026/genai-observability/
- https://github.com/Arize-ai/openinference/blob/main/spec/semantic_conventions.md
- https://arize.com/resources/llm-and-agent-evaluation-platforms/
- https://langfuse.com/docs/security-and-guardrails

**Externalized authorization**
- https://openid.net/wg/authzen/specifications/
- https://openid.github.io/authzen/
- https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/
- https://www.openpolicyagent.org/docs/integration/
- https://www.openpolicyagent.org/docs/latest/rest-api/
- https://github.com/open-policy-agent/opa/issues/8449
- https://docs.cedarpolicy.com/
- https://github.com/cedar-policy
- https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/

**State / rate limiting**
- https://redis.io/blog/redis-cell-rate-limiting-redis-module/
- https://github.com/brandur/redis-cell
- https://github.com/rwz/redis-gcra
- https://github.com/Losant/redis-gcra

**Tamper-evident logs**
- https://datatracker.ietf.org/doc/html/rfc9162
- https://github.com/google/trillian
- https://edu.chainguard.dev/open-source/sigstore/rekor/an-introduction-to-rekor/
- https://blog.sigstore.dev/rekor-v2-ga/
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- https://www.dolthub.com/blog/2024-08-12-qldb-deprecated-alternatives/
- https://www.infoq.com/news/2024/07/aws-kill-qldb/
- https://techcommunity.microsoft.com/blog/azuresqlblog/moving-from-amazon-quantum-ledger-database-qldb-to-ledger-in-azure-sql/4246237

**Key management**
- https://aws.amazon.com/blogs/security/digital-signing-asymmetric-keys-aws-kms/
- https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html
- https://workos.com/blog/developers-guide-jwks
- https://github.com/outfoxx/vault-plugin-secrets-jwt

**Workload identity**
- https://spiffe.io/docs/latest/spiffe-about/overview/
- https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/
- https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/

**Deployment modes**
- https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter
- https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter

**Streaming interception references**
- https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail
- https://docs.litellm.ai/docs/proxy/call_hooks
- https://developers.cloudflare.com/ai-gateway/features/guardrails/
- https://developers.cloudflare.com/ai-gateway/

**Detection**
- https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Prompt-Guard-2/86M/MODEL_CARD.md
- https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M
- https://ai.meta.com/blog/ai-defenders-program-llama-protection-tools/
- https://arxiv.org/abs/2505.03574
- https://arxiv.org/pdf/2505.03574
- https://meta-llama.github.io/PurpleLlama/LlamaFirewall/docs/documentation/llamafirewall-architecture/architecture
- https://docs.nvidia.com/nemo/guardrails/about-nemo-guardrails-library/overview
- https://docs.nvidia.com/nemo/guardrails/get-started/tutorials/nemoguard-jailbreakdetect-deployment
- https://arxiv.org/abs/2503.18813
- https://github.com/google-research/camel-prompt-injection
- https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
- https://simonwillison.net/2023/Apr/25/dual-llm-pattern/
- https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/
- https://arxiv.org/abs/2406.13352
- https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2
- https://huggingface.co/BAAI/bge-small-en-v1.5
- https://huggingface.co/BAAI/bge-base-en-v1.5
- https://microsoft.github.io/presidio/analyzer/
- https://microsoft.github.io/presidio/anonymizer/

**Competitors**
- https://docs.lakera.ai/
- https://www.nightfall.ai/blog/prompt-injection-protection
- https://github.com/protectai/llm-guard
- https://github.com/protectai
- https://arize.com/resources/llm-and-agent-evaluation-platforms/
- https://api7.ai/portkey-vs-litellm
- https://portkey.ai/alternatives/litellm-alternatives

---

## 8. Confidence & gaps

- **MCP `2026-07-28` is authoritative and fetched** from the spec changelog + tools + authorization
  pages; high confidence. The stateless rewrite and Sampling/Roots/Logging deprecation are recent
  (July 2026) — SDK support is still catching up, so "backward compatibility with `2025-06-18`
  stateful servers" remains a practical requirement Atlas must carry.
- **OpenAI Responses API streaming event names** (`response.function_call_arguments.delta/.done`)
  are from secondary summaries of the reference, not a fetched reference page — verify exact event
  strings against `developers.openai.com/api/reference/responses` before implementing.
- **OTel GenAI `execute_tool` span** — the conventions list the operation name but the fetched
  page did not expose a dedicated required-attribute table for tool spans; `gen_ai.tool.*` keys are
  from the broader semconv docs and blog. Treat the exact attribute set as "stabilising".
- **OpenInference span-kind list and tool attribute names** are from the spec repo summary, not a
  line-by-line read; `GUARDRAIL` kind exists but confirm the exact attribute keys.
- **AuthZEN**: request/response shapes and endpoints fetched from `openid.github.io/authzen`;
  "final OpenID spec 2026-01-11" and the AARP/COAZ working-group drafts are from OpenID
  announcements — COAZ (MCP tool authz profile) is a draft, not final.
- **Competitor internals** (Prompt Security post-SentinelOne, Invariant post-Snyk) rely partly on
  analyst write-ups; product docs may have moved behind the acquirer's site. Capability claims are
  directional.
- **Latency numbers** for Prompt Guard 2 (~92 ms / ~19 ms) are GPU figures from the model card
  context; CPU latency (Atlas's likely deployment) is materially higher and unbenchmarked here.
- **Cedar in Python**: there is no first-party Python engine; "sidecar or FFI" is an inference from
  the Rust-crate-only surface, not a documented Atlas-specific integration path.
- No primary source was located for a Portkey/Cloudflare *reference implementation* of tool-call
  delta buffering specifically (as opposed to general streaming guardrails); LiteLLM's
  `async_post_call_streaming_iterator_hook` is the closest documented primitive.
