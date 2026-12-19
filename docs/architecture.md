# Facet Architecture & Design RFC

Facet is a Go + Buf compiler and lightweight runtime that projects a single **Protobuf Core gRPC service** (owning consistent business logic and authorization) into multiple **separate-process, type-safe, authz-enforced BFF surfaces** — Web, Mobile, External API, Internal gRPC, and MCP (Model Context Protocol for AI Agents).

---

## 1. Core Design Principles

1. **Core `.proto` stays pure**: Core protobuf files describe domain RPCs and minimal Core authorization contracts (`facet.authz.v1.rule`). They never accumulate Web UI routing, Mobile payload quirks, or MCP prompt hints.
2. **Process isolation between BFF and Core**: BFFs run as separate edge processes talking **native gRPC over HTTP/2 (`h2c` / TLS)** to Core. Even UI capability flags (`can_cancel`, `can_delete`) are evaluated via Core's `facet.authz.v1.CapabilityService` gRPC RPC rather than sharing DB/policy handles with BFFs.
3. **Compile-time safety over runtime surprises**: Surface Specs are statically compiled against Core Protobuf descriptors via `protocompile` + `cel-go`:
   - Field typos, type mismatches, and DAG cycles fail at build time.
   - Repeated message projections (`repeated Order` → `[]OrderSummary`) and optional `max_items` caps are type-checked automatically.
   - Authz surface violations (`scope_ceiling`, `AI_AGENT_POLICY`, `auth: public` calling authenticated Core RPCs) fail at compile time.
   - `facet breaking` detects surface-level breaking changes across spec versions; `facet openapi` emits OpenAPI 3.1.0 for client SDKs.
4. **Readable, reflection-free Go output**: Facet generates idiomatic Go code plugging into `net/http` and `connectrpc.com/connect`.

---

## 2. Token Exchange, Cryptography & 3-Hour Automatic Key Rotation

Every BFF terminates surface-specific authentication (`AuthAdapter` / `ChainAdapters`) and exchanges it for a **short-lived internal token** (`Principal`, default TTL 60s) sent over gRPC metadata (`X-Facet-Internal-Token`):

- **Default Algorithm — ES384**: ECDSA over NIST P-384 with SHA-384 (RFC 7518 JWS).
- **Post-Quantum Opt-In — ML-DSA-65**: NIST FIPS 204 lattice-based signatures (`auth.WithAlgorithm(auth.AlgMLDSA65)`), serialized in JWKS using JOSE `AKP` (`kty: "AKP"`).
- **`kid` + 3-Hour Automatic Rotation**: Each BFF runs a `RotatingKeyManager` (`DefaultRotationInterval = 3h`, retaining the previous key for zero-downtime overlap) and exposes `/.well-known/jwks.json`.
- **Core Verification**: Core's `Verifier` resolves keys dynamically via `RemoteJWKSProvider` (auto-refreshing on unknown `kid` with DoS cooldown) and enforces:
  - Issuer → `AllowedSurface` pinning (an MCP key cannot mint a Web/Internal token)
  - Issuer → `ScopeCeiling` enforcement (defense-in-depth alongside edge attenuation)
  - Issuer → `AllowedAlgs` pinning (prevents algorithm downgrade/confusion)

---

## 3. Core Authorization, Context Witness Guard & Audit Trail

Core evaluates every request as an intersection:

$$\text{Allowed} = \text{TokenScope}(\text{scopes}, \text{action}) \;\land\; \text{ResourceAuthz}(\text{sub}, \text{tenant}, \text{action}, \text{resource}) \;\land\; \text{ActorPolicy}(\text{act}, \text{assurance})$$

- **Default-Deny**: Any Core RPC missing `(facet.authz.v1.rule)` is rejected.
- **Context Witness Guard**: For RPCs with `RESOURCE_CHECK_REQUIRED`, the Core Interceptor injects a mutable witness into `ctx`. If the handler returns without calling `authz.Require(ctx, ...)`, the interceptor discards the response and returns `CodeInternal` (which BFFs sanitize to a safe message + `trace_id`/`span_id`).
- **Native W3C Trace Context (zero OTel dependency)**: `pkg/tracectx` handles `traceparent` / `tracestate` and parent/child `span_id` propagation out of the box across HTTP/MCP edges, parallel BFF→Core gRPC calls, and Core handlers — remaining 100% wire-compatible if you later opt in to OpenTelemetry.
- **Uniform Audit Trail**: `authz.WithAuditSink(...)` records every allow/deny decision with `Surface`, `Subject`, `ActorID`, `ActorKind`, `TenantID`, `TokenID`, `TraceID`, `SpanID`, `ParentSpanID`, `Procedure`, and latency.

---

## 4. Edge Auth, Cryptographic Confirmation & Escape Hatch

- **RFC 9728 Challenges**: Returning `*auth.ChallengeError` emits `WWW-Authenticate` headers on HTTP `401` for automatic MCP OAuth 2.1 discovery.
- **Cryptographic Confirmation (`SignedConfirmationTicket`)**: Destructive MCP tools verify a host/IdP-signed ES384 or ML-DSA-65 ticket bound to `(subject, tool_name, sha256(canonical_args), exp)` before promoting `AssuranceUserConfirmed`. Missing confirmation returns structured recovery hints (`error_code: "confirmation_required"`).
- **Escape Hatch (`handler: custom`)**: Operations needing imperative logic (e.g. partial-failure batch operations or `auth: public` / `auth: optional` endpoints) emit a typed `CustomHandlers` interface wired into `NewBFF(...)` while Facet continues managing routing, auth, Token Exchange, and OpenAPI generation.
