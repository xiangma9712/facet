# Facet (`facet-go`) Architecture & Design RFC

Facet is a **Protobuf-driven exposure-policy compiler, default-deny field projector, and CI governance auditor** — a golden path for building presentation-agnostic Core components in Go + Buf and projecting them onto separate-process, type-safe, authz-enforced BFF surfaces (Web, Mobile, External API, Internal gRPC, and MCP for AI Agents).

---

## 1. Core Design Principles

1. **Presentation-agnostic Core**: Core `.proto` files define domain RPCs and minimal Core authorization contracts (`facet.authz.v1.rule`). They never accumulate Web UI routing, Mobile payload quirks, or MCP prompt hints.
2. **Process isolation between BFF and Core**: BFFs run as separate edge processes talking **native gRPC over HTTP/2 (`TLS/mTLS` in production, `h2c` only for local dev or mTLS service meshes)**. Even UI capability flags (`can_cancel`, `can_delete`) are evaluated via Core's `facet.authz.v1.CapabilityService` gRPC RPC rather than sharing DB/policy handles with BFFs.
3. **Compile-time safety over runtime surprises**: Surface Specs compile against either a `.proto` source directory or a `buf build` binary `FileDescriptorSet` (`.binpb`):
   - Field typos, type mismatches, and DAG cycles fail at build time.
   - Repeated message projections (`repeated Order` → `[]OrderSummary`) and optional `max_items` caps are type-checked automatically.
   - Authz surface violations (`scope_ceiling`, `AI_AGENT_POLICY`, `auth: public` calling authenticated Core RPCs) fail at compile time.
   - `facet breaking` detects surface-level breaking changes across spec versions; `facet openapi` emits OpenAPI 3.1.0 with declarative input constraints; `schemas/surface.v1.schema.json` powers IDE autocomplete.
4. **Readable, reflection-free Go output with an Escape Hatch**: Facet emits idiomatic Go plugging into `net/http` and `connectrpc.com/connect`. Operations marked `handler: custom` generate a typed `CustomHandlers` interface while Facet continues owning routing, auth, validation, Token Exchange, and OpenAPI.

---

## 2. Non-Goals

- **Not a generic API Gateway or arbitrary external REST aggregator**: Facet intentionally omits direct bundling of third-party REST APIs in Surface Specs. External integrations belong behind a Core domain gRPC adapter (Anti-Corruption Layer) so Authz, caching, and auditing stay uniform — or inside a `handler: custom` Escape Hatch when truly surface-specific.
- **Not an Authorization Engine or Identity Provider**: Facet defines the contract, propagation, and enforcement hooks; teams plug in OpenFGA/SpiceDB/Cedar/SQL for resource authz and Cookie/OIDC/API Key/MCP OAuth 2.1 for edge auth.
- **Not a replacement for TLS/mTLS**: `h2c` helpers simplify local development and service-mesh deployments, but untrusted internal networks must run HTTP/2 over TLS or mTLS so short-lived internal tokens are never sent in plaintext.

---

## 2.5. Progressive Adoption Architecture (Zero Lock-In)

Facet separates its **static governance compiler** (required core) from its **runtime security guard** and its **reference token-exchange stack** (optional batteries-included layer), so teams can adopt one level at a time without replacing existing infrastructure:

| Level | Components | External Runtime Deps | Ideal Adopter |
|---|---|---|---|
| **Level 1: Schema, Validator & Minimal Codegen** | `facet validate`, `facet audit`, `facet breaking`, `facet openapi`, `facet gen -client minimal` | Zero `facet/pkg/*` or `connectrpc` deps (stdlib HTTP, pure Go client interfaces, `MCPToolDef`) | Teams with existing gRPC/Envoy/OIDC/MCP stacks who want compile-time safety, data-lineage audits, and reflection-free projections first |
| **Level 2: Thin Core Authz Guard** | `(facet.authz.v1.rule)`, `(facet.authz.v1.sensitivity)`, `pkg/authz.Engine` (Connect adapter in `pkg/authz`, standard `google.golang.org/grpc` adapter in `pkg/authz/grpc`) with `WithPrincipalExtractor` | Minimal Core interceptor (no Facet signing keys or verifier required) | Teams with SPIFFE/mTLS/OIDC gateways who want Default-Deny, AI Policy, Context Witness Guard, and uniform `AuditSink` |
| **Level 3: Opt-in Reference Stack** | `pkg/auth` (ES384 default / opt-in `pkg/auth/pqc` ML-DSA-65, 3h JWKS rotation, one-time `SignedConfirmationTicket`), `pkg/runtime`, `pkg/tracectx` | Optional reference implementation | New services and PoCs wanting an end-to-end golden path out of the box |

### Multi-Module Workspace (`go.work`)

To keep production SBOMs minimal, the repository is split into 5 independent Go modules coordinated by a root `go.work`:

| Module | Purpose | Notable Dependencies |
|---|---|---|
| `github.com/xiangma9712/facet` (`.`) | Lightweight Core runtime (`pkg/auth`, `pkg/authz`, `pkg/runtime`, `pkg/tracectx`, `gen/proto`) | **Zero** `cloudflare/circl`, `cel-go`, `protocompile`, `yaml.v3`, or `google.golang.org/grpc` |
| `github.com/xiangma9712/facet/cmd/facet` | Static governance CLI & compiler (`validate`, `audit`, `gen`, `openapi`, `breaking`) | `cel.dev/cel-go`, `protocompile`, `yaml.v3` |
| `github.com/xiangma9712/facet/pkg/auth/pqc` | Opt-in post-quantum ML-DSA-65 signing (`FIPS 204`) | `github.com/cloudflare/circl` |
| `github.com/xiangma9712/facet/pkg/authz/grpc` | Standard `google.golang.org/grpc` unary server & client interceptors (`authzgrpc`) | `google.golang.org/grpc` |
| `github.com/xiangma9712/facet/examples` | Non-publishable runnable `quickstart` & `commerce` demos | Local workspace `replace` directives |

### Field Sensitivity & Data Lineage (`facet.authz.v1.sensitivity`)

Core proto fields can declare `FIELD_SENSITIVITY_PUBLIC`, `INTERNAL`, `PII`, or `SECRET`:
- `SECRET` is rejected on **every** surface at compile time.
- `INTERNAL` is rejected on any surface except `internal`.
- `PII` is rejected on `auth: public` operations and requires a `when:` guard on `mcp`.
- `facet audit` produces Core RPC authz coverage, a cross-surface Data Lineage matrix, and CI-gateable findings (`missing_authz_rule`, `unannotated_sensitive_field`, `unguarded_pii`, `mcp_unbounded_list`) in `text`, `markdown`, or `json`.

---

## 3. Token Exchange, Cryptography & 3-Hour Automatic Key Rotation

Every BFF terminates surface-specific authentication (`AuthAdapter` / `ChainAdapters`) and exchanges it for a **short-lived internal token** (`Principal`, default TTL 60s) sent over gRPC metadata (`X-Facet-Internal-Token`):

- **Default Algorithm — ES384 (Zero External Crypto Deps)**: ECDSA over NIST P-384 with SHA-384 (RFC 7518 JWS), implemented purely with Go's standard library.
- **Post-Quantum Opt-In — ML-DSA-65**: Isolated in `pkg/auth/pqc` (NIST FIPS 204 via `cloudflare/circl`, enabled via blank import `_ "github.com/xiangma9712/facet/pkg/auth/pqc"`), serialized in JWKS using JOSE `AKP` (`kty: "AKP"`).
- **`kid` + 3-Hour Automatic Rotation**: Each BFF runs a `RotatingKeyManager` (`DefaultRotationInterval = 3h`, retaining the previous key for zero-downtime overlap) and exposes `/.well-known/jwks.json`.
- **Core Verification**: `RemoteJWKSProvider` supports startup `Warmup(ctx)` and `Ready()` for `/readyz` probes, auto-refreshes on unknown `kid` (with DoS cooldown), and pins each issuer to:
  - `AllowedSurface` (an MCP key cannot mint a Web/Internal token)
  - `ScopeCeiling` (defense-in-depth alongside edge attenuation)
  - `AllowedAlgs` (prevents algorithm downgrade/confusion)

---

## 4. Core Authorization, Context Witness Guard & Observability

Core evaluates every request as an intersection:

$$\text{Allowed} = \text{TokenScope}(\text{scopes}, \text{action}) \;\land\; \text{ResourceAuthz}(\text{sub}, \text{tenant}, \text{action}, \text{resource}) \;\land\; \text{ActorPolicy}(\text{act}, \text{assurance})$$

- **Default-Deny**: Any Core RPC missing `(facet.authz.v1.rule)` is rejected.
- **Context Witness Guard**: For RPCs with `RESOURCE_CHECK_REQUIRED`, the Core Interceptor injects a mutable witness into `ctx`. If the handler returns without calling `authz.Require(ctx, ...)`, the interceptor discards the response and returns `CodeInternal` (sanitized by BFFs with `trace_id`/`span_id`).
  - *List query best practice*: For `List*` RPCs, calling `authz.Require` satisfies tenant/collection-level admission, while handlers must still scope SQL/store queries by `principal.TenantID` and `principal.Subject` (or Row-Level Security / OpenFGA `ListObjects`).
- **Native W3C Trace Context (zero OTel dependency)**: `pkg/tracectx` handles `traceparent` / `tracestate` and parent/child `span_id` propagation across HTTP/MCP edges, parallel BFF→Core gRPC calls, and Core handlers — 100% wire-compatible with OpenTelemetry.
- **Audit Trail & BFF `StepObserver`**: `authz.WithAuditSink(...)` records Core allow/deny decisions with `TraceID`, `SpanID`, `ParentSpanID`, `Surface`, `Subject`, `ActorID`, `TenantID`, and `TokenID`. `BFF.Observer` (`runtime.StepObserver`) tracks per-step latency and `Degraded: true` fallback events on `on_error: optional` steps.

---

## 5. Edge Auth, Input Validation & One-Time MCP Confirmation

- **RFC 9728 Challenges**: Returning `*auth.ChallengeError` emits `WWW-Authenticate` headers on HTTP `401` for automatic MCP OAuth 2.1 discovery.
- **Dynamic MCP `tools/list` Filtering**: When an `Authorization` header is present (or `FilterToolsByAuth` is enabled), `tools/list` hides tools whose `RequiredScopes` are missing from the caller's `Principal`.
- **One-Time Cryptographic Confirmation (`SignedConfirmationTicket` + `NonceStore`)**: Destructive MCP tools verify a host/IdP-signed ticket bound to `(jti, subject, tool_name, sha256(canonical_args), exp)`. With a `NonceStore` configured (`InMemoryNonceStore` or Redis/DB-backed for multi-replica BFFs), replayed tickets are rejected with `ErrConfirmationReplayed`. Missing confirmation returns structured recovery hints (`error_code: "confirmation_required"`).
- **Declarative Input Validation**: Constraints on `input` fields (`required`, `min`, `max`, `min_length`, `max_length`, `pattern`, `enum`) generate `<Op>Input.Validate()` returning HTTP `400` with per-field errors and propagate into OpenAPI 3.1 and MCP `inputSchema`.

---

## 6. Roadmap

- Add official MCP Go SDK registration helpers consuming `-client minimal` `MCPToolDef` outputs.
- Emit TypeScript types/clients from the same CompiledSurface IR alongside OpenAPI 3.1.
