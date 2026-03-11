# PHP AI Firewall — Specification

**Status:** Draft (v0.1)  \
**Last updated:** 2026-03-11  \
**Audience:** PHP architects, backend engineers, security engineers

## 1. Purpose

This document specifies a reusable **AI security middleware** (“AI Firewall”) for PHP applications.

The AI Firewall sits on the request/response path for endpoints that:
- accept user prompts/messages and call an LLM provider (OpenAI/Azure/Anthropic/etc.), or
- expose an internal “AI gateway” service, or
- use tools / function calling / agents.

It enforces security and governance controls such as prompt-injection resistance, data loss prevention (DLP), tool-use constraints, rate limiting, and audit logging.

## 2. Non-Goals

- This is **not** a general WAF replacement for all HTTP traffic.
- This does not attempt to guarantee “jailbreak-proof” behavior; it provides layered defenses.
- This spec does not mandate a single LLM vendor or SDK.
- This does not define a UI or admin console.

## 3. Design Principles

1. **Framework-agnostic**: primary integration via **PSR-15** middleware, PSR-7 HTTP messages.
2. **Deterministic-first**: rules, allow/deny lists, schemas, and DLP patterns run before optional AI classifiers.
3. **Pluggable pipeline**: analyzers, policies, redactors, and adapters are replaceable.
4. **Fail-safe configurable**: per-route/tenant control for fail-open vs fail-closed.
5. **Privacy by default**: minimize retained prompt/output data; support redaction and hashing.
6. **Observability**: structured logs, metrics, and traces.

### 3.1 Defense in Depth

This specification intentionally applies a **defense-in-depth** strategy: multiple independent controls are applied at different points in the AI interaction lifecycle so that a single bypass or failure does not result in full compromise.

**In-scope layers (provided by the AI Firewall):**

1. **Pre-validation / normalization**
   - Enforce content type, schema, and size limits before any LLM call.
   - Normalize requests so subsequent controls can be consistent and testable.

2. **Deterministic input protections (before the provider call)**
   - Prompt-injection heuristics.
   - DLP detection for secrets and regulated data.
   - Context source labeling to distinguish trusted instructions vs untrusted content.

3. **Policy enforcement & safe failure behavior**
   - Centralized decisioning (`allow/sanitize/block/monitor/challenge`).
   - Explicit `fail_open` vs `fail_closed` behavior per route/tenant.

4. **Tool containment (when tools/function calling are enabled)**
   - Tool allowlists/denylists.
   - Tool argument validation.
   - SSRF/egress-style protections for URL-fetch tools.
   - Limits on tool calls.

5. **Output protections (after the provider call)**
   - Output DLP and redaction.
   - Tool-call filtering/stripping.
   - Truncation and safe error responses.

6. **Detection, auditing, and operational guardrails**
   - Structured audit events, correlation IDs, and logging.
   - Rate limiting and cost controls.
   - Multi-tenant isolation requirements.

**Out-of-scope but expected outer layers (owned by the hosting platform/application):**
- Authentication/authorization for endpoints and tools.
- Secrets management (vault/KMS), key rotation, and least-privilege IAM.
- Network egress controls (firewalls, DNS policies, allowlisted outbound destinations).
- Secure SDLC practices (dependency scanning, SAST/DAST) and environment hardening.
- Provider-side safety configuration (model selection, moderation endpoints), where applicable.

### 3.2 Security Principles

In addition to defense in depth, the AI Firewall follows these security strategies:

1. **Least privilege (default deny)**
   - Tools/function calling are governed by allowlists/denylists and per-route limits.
   - Capabilities not explicitly allowed by policy are treated as disallowed.

2. **Fail-safe defaults**
   - Policies explicitly define `fail_closed` vs `fail_open` so high-risk routes can block on uncertainty.

3. **Complete mediation**
   - AI requests/responses are routed through a centralized policy + enforcer pipeline instead of scattered checks.

4. **Input validation and canonicalization**
   - Requests are schema-validated and normalized into a canonical `AiRequest` model before analysis.

5. **Data minimization and privacy-by-default**
   - Logging is configurable (`none/hash/redact/full`) and redaction is supported to reduce sensitive data exposure.

6. **Explicit trust boundaries**
   - Untrusted context is labeled and handled differently from trusted system/developer instructions.

7. **Isolation**
   - Tenant scoping is explicit and caches/rate-limit buckets are not mixed across tenants by default.

## 4. Terminology

- **AI Request**: a normalized representation of a model call request (messages, tools, system prompt, metadata).
- **AI Response**: normalized model output (assistant text, tool calls, token usage, provider metadata).
- **Route**: an application endpoint or logical AI use-case (e.g., `support-chat`, `code-review`).
- **Policy**: configuration describing required checks, thresholds, allowed tools, and actions.
- **Decision**: result of enforcement: `allow`, `sanitize`, `block`, `challenge`, `monitor`.
- **Analyzer**: a component that inspects AI Request/Response and emits findings.

## 5. Threat Model (What we defend against)

The AI Firewall is designed to mitigate:

1. **Prompt injection / indirect prompt injection**
   - User tries to override system instructions or exfiltrate secrets.
   - Untrusted content (web pages, docs, emails) introduces malicious instructions.

2. **Data exfiltration / sensitive data leakage**
   - PII/PHI/PCI, secrets, credentials, tokens, internal URLs.
   - Multi-tenant data isolation failures (tenant A sees tenant B).

3. **Unauthorized tool use / agent abuse**
   - Model uses tools to call internal services, browse, execute code, or perform SSRF.
   - Tool arguments contain injection payloads.

4. **Policy violations**
   - Disallowed topics, unsupported jurisdictions, compliance constraints.

5. **Operational abuse**
   - Cost abuse (token flooding), rate-limit bypass, denial-of-wallet.

Out of scope (but may be detected): client-side malware, network-layer DDoS, zero-day exploitation of PHP runtime.

## 6. High-Level Architecture

The AI Firewall is a library composed of:

1. **HTTP Middleware Layer (PSR-15)**
   - Captures inbound request context.
   - Builds a normalized AI Request (from JSON payload, form data, etc.).
   - Executes policy pipeline.
   - Optionally intercepts/validates outbound AI responses.

2. **Normalization/Adapter Layer**
   - Translates framework HTTP request to `AiRequest`.
   - Translates provider-specific payloads to/from normalized format.

3. **Policy & Enforcement Layer**
   - Resolves policy by route/tenant/user.
   - Runs analyzers (input/output/tool-use).
   - Applies actions (block/sanitize/allow).

4. **Telemetry Layer**
   - PSR-3 structured logs.
   - Metrics interface (pluggable) and optional OpenTelemetry.
   - Audit event sink.

### 6.1 Data Flow (conceptual)

1. Incoming HTTP request → middleware
2. Extract/normalize AI request → `AiRequest`
3. Policy resolution → `Policy`
4. Run input analyzers → findings
5. Enforcement decision → allow/sanitize/block
6. If allow/sanitize: pass to application handler (which calls provider)
7. Optional: capture AI response → `AiResponse`
8. Run output/tool analyzers → findings
9. Post-enforcement action: redact/strip tool calls/block response
10. Return final HTTP response

### 6.2 Enforcement Pipeline (detailed)

This section expands the conceptual flow into the concrete **analyze → decide → enforce** pipeline that implementations should follow.

#### 6.2.1 HTTP pipeline (PSR-15)

1. **Enter middleware and create context**
   - Create an `EnforcementContext` containing `routeId`, `tenantId`, `userId`, and a `correlationId`.
   - Capture request metadata such as IP/user agent where available.

2. **Extract and normalize to `AiRequest`**
   - Parse the incoming request payload.
   - Normalize it into a canonical `AiRequest` (messages/prompt, tools, metadata).

3. **Resolve the `Policy`**
   - Use `PolicyResolverInterface` to select the applicable policy deterministically.

4. **Analyze input → produce findings**
   - Run deterministic analyzers (shape/limits, prompt-injection heuristics, DLP, tool allow/deny, tool argument validation).
   - Emit `Finding[]` with severity/category/evidence.

5. **Decide and enforce (input)**
   - Aggregate findings according to policy and compute a `Decision`.
   - Actions:
     - `block`: return a safe error response (no sensitive detection details by default).
     - `sanitize`: apply explicit sanitization (redaction, truncation, tool stripping) before the provider call.
     - `allow`/`monitor`: pass through.

6. **Call the application handler/provider**
   - Only executed if the decision is `allow`, `monitor`, or `sanitize`.

7. **(Optional) Normalize response to `AiResponse`**
   - If using the gateway pattern (`AiClient` wrapper), normalize provider output into `AiResponse`.
   - If using HTTP response interception, parse upstream JSON response on a best-effort basis.

8. **Analyze output/tool calls → produce findings**
   - Run output analyzers (output DLP/redaction rules, policy compliance checks, tool call filtering).

9. **Decide and enforce (output)**
   - Apply post-actions such as redaction, tool-call stripping, truncation, or blocking the response.

10. **Audit and telemetry throughout**
   - Emit structured events for decisions and findings with `correlationId`.
   - Apply privacy controls for what is recorded (`none/hash/redact/full`).

#### 6.2.2 CLI pipeline (adaptation)

The CLI variant uses the same core pipeline components (policy resolution, analyzers, enforcer, audit). Only the **entrypoint and extraction** differ.

1. **Route mapping**
   - `routeId` SHOULD be derived from the command/use-case name (e.g., `chat:ask`, `agent:run`).

2. **Extraction**
   - Build `AiRequest` from argv/stdin/config instead of HTTP request bodies.

3. **Enforcement points**
   - Input enforcement MUST occur before calling the LLM provider.
   - Output enforcement SHOULD occur before writing to stdout or files.

4. **CLI-specific metadata (recommended)**
   - Include `cwd`, `repo` (if applicable), and interactive mode flags in `metadata`.

## 7. Integration Targets

**Primary**: PSR-15 middleware (e.g., Mezzio, Slim 4, Laminas Stratigility).  \
**Adapters** (optional packages):
- Symfony: `HttpKernel` event listener or middleware bridge
- Laravel: middleware wrapper / service provider

The core MUST not depend on any specific framework.

## 8. Functional Requirements

### 8.1 Request normalization

The AI Firewall MUST support building `AiRequest` from typical LLM gateway shapes:
- `messages[]` (role/content)
- `prompt` (single string)
- `system` / `instruction`
- `tools[]` / `functions[]` definitions and tool choice settings
- metadata: `tenantId`, `userId`, `routeId`, `ip`, `userAgent`, `sessionId`, `correlationId`

The normalized model MUST preserve:
- ordering of messages
- separation of user / system / developer instructions
- tool definitions and tool call intents

### 8.2 Policy resolution

The system MUST support a policy selection strategy based on:
- route identifier
- tenant identifier
- authenticated user / roles
- environment (dev/stage/prod)

Policy resolution MUST be deterministic and not require an LLM.

### 8.3 Input protection

The AI Firewall MUST support the following controls (policy-driven):

- **Prompt length & token budget guardrails**
- **Content-type enforcement** (JSON only, etc.)
- **Schema validation** for expected payloads
- **Prompt injection heuristics** (keyword patterns, instruction overrides, hidden directives)
- **DLP detection** (regex + optional classifiers) for:
  - secrets (API keys, tokens)
  - PII (emails, phone numbers, IDs)
  - tenant boundary markers (customer IDs, account numbers)
- **Context source labeling**: mark untrusted documents vs trusted instructions

Actions MUST be configurable per control: allow / sanitize / block / monitor.

### 8.4 Tool / function calling controls

If tools are enabled, the AI Firewall MUST support:

- **Allowlist/denylist tools** by route/tenant
- **Tool argument validation** (JSON schema or custom validator)
- **SSRF and internal network access prevention** for tools that fetch URLs
- **Command execution prevention** for tools that run shell/code (default deny)
- **Max tool calls** per request

### 8.5 Output protection

When configured, the AI Firewall MUST be able to inspect AI outputs and enforce:

- **DLP on output** (prevent leaking secrets/PII)
- **Policy compliance** (disallowed content categories)
- **Tool call filtering** (strip or block unsafe tool calls)
- **Redaction** (mask sensitive substrings) and **response truncation**

### 8.6 Audit and observability

The system MUST emit structured events for:
- decisions (allow/sanitize/block)
- findings (rule hits, classifier scores)
- policy version / policy id
- request identifiers (correlation id)

The system MUST support:
- PSR-3 logger injection
- a pluggable audit sink (file, syslog, HTTP collector, queue)

### 8.7 Multi-tenant isolation

The system MUST provide explicit tenant scoping in `PolicyResolver` and in audit fields.
It MUST NOT mix caches or rate limit buckets across tenants unless explicitly configured.

## 9. Non-Functional Requirements

### 9.1 Performance

- Deterministic checks SHOULD be fast and allocation-light.
- AI-based classification MUST be optional; it SHOULD be callable asynchronously in future (not required for v0.1).

### 9.2 Reliability and failure modes

Each policy MUST define a `failureMode`:
- `fail_closed`: block when critical checks cannot run
- `fail_open`: allow but emit high-severity audit event

The system MUST degrade gracefully when:
- the audit sink is unavailable (buffer or drop with warning)
- an external classifier is unavailable

### 9.3 Privacy & data handling

Policies MUST be able to configure:
- whether prompts/outputs are logged verbatim, redacted, hashed, or not logged
- retention hints for audit events
- field-level redaction rules

Defaults SHOULD favor minimal retention.

### 9.4 Compatibility

Core interfaces MUST target:
- PHP 8.1+ (recommended)
- PSR-7, PSR-15, PSR-3

Caching/rate limiting MAY use PSR-6 or PSR-16.

## 10. Core Domain Model

### 10.1 `AiRequest`

Minimum fields:
- `routeId: string`
- `tenantId: string|null`
- `userId: string|null`
- `messages: list<Message>` (or `prompt`)
- `tools: list<ToolDefinition>`
- `metadata: array<string, mixed>`

`Message` fields:
- `role: 'system'|'developer'|'user'|'assistant'|'tool'`
- `content: string|array` (allowing provider-specific rich parts)
- `name: string|null`

### 10.2 `AiResponse`

Minimum fields:
- `assistantMessages: list<Message>`
- `toolCalls: list<ToolCall>`
- `usage: array{inputTokens?:int, outputTokens?:int, totalTokens?:int}`
- `provider: array<string, mixed>`

## 11. Policy Model

Policies MUST be serializable and versionable.

### 11.1 Policy fields (suggested)

- `id: string`
- `version: string`
- `failureMode: 'fail_open'|'fail_closed'`
- `input`:
  - `maxChars`, `maxMessages`, `maxTools`
  - `dlp`: enabled + rule set
  - `promptInjection`: enabled + sensitivity
- `tools`:
  - `allowedTools: string[]` (default empty)
  - `blockedTools: string[]`
  - `maxToolCalls: int`
  - `argumentSchemas: map<string, schema>`
- `output`:
  - `dlp`: enabled + rule set
  - `redaction`: enabled + patterns
  - `blockOnFindings: string[]`
- `rateLimit`:
  - `enabled: bool`
  - `bucket: 'tenant'|'user'|'ip'`
  - `limit: int`
  - `windowSeconds: int`
- `audit`:
  - `logPrompt: 'none'|'hash'|'redact'|'full'`
  - `logResponse: 'none'|'hash'|'redact'|'full'`

### 11.2 Policy actions

For each control, action MUST be one of:
- `allow`
- `sanitize` (modify request/response)
- `block` (return error)
- `monitor` (allow but audit)
- `challenge` (optional; e.g., require re-auth or captcha; the core only signals)

### 11.3 Policy Schema & Validation

Policies MUST be validated before use to prevent misconfiguration from silently weakening enforcement.

#### 11.3.1 Schema versioning

- Policies SHOULD include a `schemaVersion` integer.
- This specification defines `schemaVersion: 1`.
- If `schemaVersion` is missing, implementations MAY treat it as `1` for backward compatibility during v0.1, but SHOULD emit a warning.

#### 11.3.2 Minimal JSON Schema (schemaVersion 1)

This is a minimal, implementation-oriented schema suitable for validating JSON/YAML-loaded policies (exact schema may be extended by implementations, but required fields and semantics MUST remain compatible).

```json
{
   "$schema": "https://json-schema.org/draft/2020-12/schema",
   "title": "AI Firewall Policy",
   "type": "object",
   "additionalProperties": false,
   "required": ["id", "version", "failureMode"],
   "properties": {
      "schemaVersion": {"type": "integer", "minimum": 1},
      "id": {"type": "string", "minLength": 1},
      "version": {"type": "string", "minLength": 1},
      "failureMode": {"enum": ["fail_open", "fail_closed"]},

      "input": {
         "type": "object",
         "additionalProperties": false,
         "properties": {
            "maxChars": {"type": "integer", "minimum": 1},
            "maxMessages": {"type": "integer", "minimum": 1},
            "maxTools": {"type": "integer", "minimum": 0},
            "dlp": {
               "type": "object",
               "additionalProperties": false,
               "properties": {
                  "enabled": {"type": "boolean"},
                  "ruleset": {"type": "string"}
               }
            },
            "promptInjection": {
               "type": "object",
               "additionalProperties": false,
               "properties": {
                  "enabled": {"type": "boolean"},
                  "sensitivity": {"enum": ["low", "medium", "high"]}
               }
            }
         }
      },

      "tools": {
         "type": "object",
         "additionalProperties": false,
         "properties": {
            "allowedTools": {"type": "array", "items": {"type": "string"}},
            "blockedTools": {"type": "array", "items": {"type": "string"}},
            "maxToolCalls": {"type": "integer", "minimum": 0},
            "argumentSchemas": {"type": "object"}
         }
      },

      "output": {
         "type": "object",
         "additionalProperties": false,
         "properties": {
            "dlp": {
               "type": "object",
               "additionalProperties": false,
               "properties": {
                  "enabled": {"type": "boolean"},
                  "ruleset": {"type": "string"}
               }
            },
            "redaction": {"type": "object"},
            "blockOnFindings": {"type": "array", "items": {"type": "string"}}
         }
      },

      "rateLimit": {
         "type": "object",
         "additionalProperties": false,
         "properties": {
            "enabled": {"type": "boolean"},
            "bucket": {"enum": ["tenant", "user", "ip"]},
            "limit": {"type": "integer", "minimum": 1},
            "windowSeconds": {"type": "integer", "minimum": 1}
         }
      },

      "audit": {
         "type": "object",
         "additionalProperties": false,
         "properties": {
            "logPrompt": {"enum": ["none", "hash", "redact", "full"]},
            "logResponse": {"enum": ["none", "hash", "redact", "full"]}
         }
      }
   }
}
```

#### 11.3.3 Validation rules (beyond JSON Schema)

Implementations MUST apply additional semantic validation (examples):
- `allowedTools` and `blockedTools` MUST NOT overlap.
- If tools are effectively disabled for a route, `maxToolCalls` SHOULD be `0`.
- If rate limiting is enabled, `limit` and `windowSeconds` MUST be present.

#### 11.3.4 Unknown fields and strictness

- Implementations SHOULD support a strict mode:
   - strict: reject policies with unknown fields (prevents typos from weakening controls)
   - non-strict: allow unknown fields but ignore them for enforcement; emit warnings

#### 11.3.5 Upgrade strategy

- When `schemaVersion` changes, a policy loader SHOULD either:
   - migrate the policy to the current schema, or
   - reject it with an actionable error.
- Migrations MUST be deterministic and MUST NOT require an LLM.

## 12. Analyzer Pipeline

### 12.1 Analyzer interfaces (conceptual)

Analyzers accept `AiRequest` or `AiResponse` and produce `Finding[]`:

- `Finding` fields:
  - `id: string` (stable)
  - `severity: 'low'|'medium'|'high'|'critical'`
  - `category: string` (e.g., `dlp.secret`, `prompt_injection`, `tool.ssrf`)
  - `message: string`
  - `evidence: array<string, mixed>` (MUST support redaction)
  - `actionHint?: 'allow'|'sanitize'|'block'|'monitor'`

### 12.2 Baseline analyzers (v0.1)

Deterministic analyzers (MUST be available):
- size/shape validator
- DLP regex rules
- prompt-injection heuristic rules
- tool allowlist/denylist checker
- tool argument schema validator (if schemas provided)

Optional analyzers (MAY be available):
- LLM-based classifier for injection likelihood
- semantic DLP (entity detection)
- embedding similarity checks (detect repeated attacks)

## 13. Enforcement

### 13.1 Decision computation

The enforcement engine MUST:
- aggregate findings according to policy rules
- compute a final `Decision`
- attach structured decision reasons

Precedence (default):
1. any `critical` finding with action `block` → block
2. any `high` finding with action `sanitize` → sanitize
3. otherwise allow (or monitor)

### 13.2 Sanitization

Sanitization MUST be explicit and reviewable, for example:
- redact secrets from user prompt before sending to LLM
- strip tool definitions from a request when tools are not allowed
- truncate overly long prompt segments

The engine MUST emit an audit event that sanitization occurred.

### 13.3 Blocking

When blocking, the middleware MUST return a consistent error payload:

- HTTP status: `400` for invalid requests, `403` for policy blocks, `429` for rate limits
- response body: machine-readable error code + correlation id

Example (JSON):

```json
{
	"error": {
		"code": "AI_FIREWALL_BLOCKED",
		"message": "Request blocked by security policy.",
		"correlationId": "..."
	}
}
```

The error MUST NOT leak sensitive detection details to end users by default.

## 14. Middleware API (PSR-15)

### 14.1 Core middleware responsibilities

The middleware MUST:
- create an `EnforcementContext` (route/tenant/user/request ids)
- build `AiRequest` from the HTTP request
- run `Enforcer->enforceInput(AiRequest, Policy)`
- call the next handler if allowed
- optionally capture and enforce output (see 14.3)

### 14.2 Minimal constructor dependencies

The middleware SHOULD accept:
- `PolicyResolverInterface`
- `AiRequestExtractorInterface` (HTTP → AiRequest)
- `EnforcerInterface`
- `AuditSinkInterface`
- `Psr\Log\LoggerInterface` (optional)

### 14.3 Output enforcement integration options

Two supported patterns:

**A) Gateway pattern (preferred)**
- The application calls an `AiClient` wrapper provided by this library.
- The wrapper returns `AiResponse` that can be post-enforced before returning to caller.

**B) HTTP response interception (best-effort)**
- If the upstream handler returns a JSON response containing model output, the middleware MAY parse and enforce.
- This is less reliable because response shapes vary; should be opt-in.

## 15. Provider and Framework Adapters

### 15.1 Provider adapters

Provider adapters translate provider payloads into `AiRequest/AiResponse`. The core SHOULD provide a “generic chat” adapter; vendor-specific adapters may live in separate packages.

### 15.2 Framework bridges

Bridges SHOULD only map framework request/response to PSR-7/15 or provide thin glue.
All logic remains in the core.

## 16. Configuration

### 16.1 Configuration sources

Configuration SHOULD be loadable from:
- PHP arrays (recommended)
- JSON/YAML (optional via a loader)
- environment variables for secrets

### 16.2 Example PHP config (illustrative)

```php
return [
	'ai_firewall' => [
		'defaultPolicy' => 'baseline',
		'policies' => [
			'baseline' => [
				'id' => 'baseline',
				'version' => '2026-03-11',
				'failureMode' => 'fail_closed',
				'input' => [
					'maxChars' => 8000,
					'maxMessages' => 50,
					'dlp' => ['enabled' => true, 'ruleset' => 'default'],
					'promptInjection' => ['enabled' => true, 'sensitivity' => 'medium'],
				],
				'tools' => [
					'allowedTools' => [],
					'maxToolCalls' => 0,
				],
				'output' => [
					'dlp' => ['enabled' => true, 'ruleset' => 'default'],
					'redaction' => ['enabled' => true],
				],
				'audit' => [
					'logPrompt' => 'redact',
					'logResponse' => 'redact',
				],
			],
		],
	],
];
```

## 17. Rate Limiting and Cost Controls

The system MUST support a basic rate limiting interface.

Policy SHOULD allow bounding:
- requests per window
- max prompt size
- optional max estimated tokens

If token usage is available on `AiResponse`, the system MAY also enforce:
- per-tenant daily token budgets
- per-route cost caps

## 18. Security Considerations

### 18.1 Handling secrets

- The firewall MUST treat secrets as sensitive and redact from logs by default.
- If secrets are detected in input, default behavior SHOULD be `sanitize` (redact) or `block` depending on route.

### 18.2 Supply chain and prompt templates

- System/developer prompts SHOULD be versioned and checksummed.
- Policy may require that only approved prompt template ids are used.

### 18.3 SSRF and URL tools

If a tool performs URL fetching, the firewall MUST provide guardrails:
- deny private IP ranges and link-local addresses
- deny metadata endpoints
- allowlist domains if possible

## 19. Testing Requirements

The project SHOULD provide:
- unit tests for analyzers and policy resolution
- integration tests for middleware behavior (allow/block/sanitize)
- golden tests for redaction correctness

Test data MUST avoid real secrets/PII.

## 20. Versioning & Backward Compatibility

- Public PHP interfaces MUST follow semantic versioning.
- Policy schema changes MUST be versioned; policy loaders SHOULD validate policies and apply strict/non-strict handling of unknown fields as described in 11.3.

## 21. Open Questions

1. Which endpoint shapes must be supported first (chat-only vs chat+tools vs RAG)?
2. Do we require streaming response support in v0.1 (SSE/chunked)?
3. How should `challenge` be integrated in each framework (redirect vs JSON instruction)?

