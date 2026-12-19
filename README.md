# Facet

**A golden path for building presentation-agnostic Core components in Go + Buf — and projecting them safely onto Web, Mobile, External API, and MCP.**

> **Status:** Early PoC / Working Prototype

Facet embodies one architectural conviction: **build a single, presentation-agnostic Core gRPC component** that owns consistent Business Logic and Authorization, and let a thin declarative Surface layer handle RPC bundling, field whitelisting, edge auth termination, and AI agent delegation — without polluting Core or duplicating policy rules across BFFs.

```text
proto/examples/commerce/v1/commerce.proto   (Pure Core RPCs + facet.authz.v1.rule)
   or core.binpb from `buf build -o`
        │
        ├──(protocompile / FileDescriptorSet)──▶ [ facet compiler + cel-go ]
        │                                                 ▲
surfaces/web.surface.yaml  ───────────────────────────────┤  (+ JSON Schema IDE autocomplete)
surfaces/mcp.surface.yaml  ───────────────────────────────┘
        │
        ├─▶ Generated Go BFFs (errgroup DAGs + Input.Validate + StepObserver + Escape Hatch)
        ├─▶ OpenAPI 3.1 YAML (`facet openapi`) & Surface Breaking Checks (`facet breaking`)
        │
        │   Native gRPC (HTTP/2 TLS/mTLS or h2c in mesh/dev) + X-Facet-Internal-Token
        │   (ES384 zero-crypto-dep default; opt-in ML-DSA-65 PQC via pkg/auth/pqc)
        ▼
  Core gRPC Server (Default-Deny + Scope + AI Policy + Context Witness Guard + AuditSink)
        │
        ├─▶ Core Domain Services (OrderService, CustomerService, ShippingService)
        └─▶ facet.authz.v1.CapabilityService (Remote UI capability evaluation over gRPC)
```

---

## Why Facet? (The Golden Path)

A small team can always hand-write 30 lines of `errgroup` in Go. Facet exists not just to save boilerplate, but to establish a **golden path where presentation-agnostic Core stays clean and mistakes fail at compile time**:

- **Compile-time policy enforcement**: `scope_ceiling`, `AI_AGENT_POLICY` (`DENY` / `REQUIRE_CONFIRMATION`), and `auth: public` isolation are checked against Core Protobuf descriptors at build time.
- **Zero accidental field leaks**: Views are strict whitelist `pick` projections (`internal_margin_bps`, `ssn_last4` never leak when Core evolves).
- **Single source of truth for Web, External, and MCP**: Declarative input validation, `errgroup` DAG waves, `max_items` caps, OpenAPI 3.1, MCP JSON Schemas, and `facet breaking` all stay locked to one IR.
- **Full IDE support & escape hatch**: Use `schemas/surface.v1.schema.json` for YAML autocomplete/validation in VS Code, and `handler: custom` whenever an operation genuinely needs imperative Go.

---

## Non-Goals

- **Not a generic API Gateway or arbitrary external REST aggregator**: Facet intentionally does not bundle third-party REST APIs directly inside Surface Specs. External integrations belong behind a Core domain gRPC adapter (Anti-Corruption Layer) so Authz, caching, and auditing stay consistent — or inside a `handler: custom` Escape Hatch when truly surface-specific.
- **Not a replacement for Core Authz engines**: Plug in OpenFGA, SpiceDB, Cedar, Casbin, or custom SQL checks via `authz.Authorizer`.
- **Not an Identity Provider / STS**: Plug in your edge authentication (Cookie, OIDC/DPoP, API Key, MCP OAuth 2.1, mTLS) via `auth.AuthAdapter`.

---

## Key Capabilities

1. **RPC Bundling (DAG Waves), Repeated Views & Input Validation**:
   - Compiles from either a `.proto` directory or a binary `FileDescriptorSet` (`.binpb` from `buf build -o core.binpb`) for multi-repo workflows.
   - Supports whitelist `pick` Views for single messages and `repeated` slices (`max_items` capping for MCP token budgets) plus conditional redaction (`when: auth.has_scope('pii:read')`).
   - Declarative input constraints (`min`, `max`, `min_length`, `max_length`, `pattern`, `enum`, `required`) generate `<Op>Input.Validate()` returning HTTP `400` with per-field errors and feed directly into OpenAPI 3.1 and MCP `inputSchema`.
   - HTTP metadata options: `status`, `cache_control`, `deprecated`, `sunset`, `query`, and `headers`.
2. **Separate-Process gRPC + Rotating Key Token Exchange (Zero Crypto Deps by Default)**:
   - **ES384 (ECDSA P-384 / SHA-384)** is the default signing algorithm using **Go stdlib only**.
   - **ML-DSA-65 (NIST FIPS 204 PQC)** lives in opt-in `_ "github.com/xiangma9712/facet/pkg/auth/pqc"`, so users who only need ES384 never pull in `cloudflare/circl`.
   - `RotatingKeyManager` rotates keys every **3 hours** by default with overlap retention and `/.well-known/jwks.json`; `RemoteJWKSProvider` supports `Warmup`/`Ready()` for `/readyz` probes and auto-refreshes on unknown `kid`.
   - Core pins each issuer to its `AllowedSurface`, `ScopeCeiling`, and `AllowedAlgs`.
   - Note: `runtime.NewGRPCServerHandler` (`h2c`) is for local dev or mTLS service-mesh networks; always terminate TLS/mTLS on untrusted networks.
3. **Edge Auth, MCP Security & Agent UX**:
   - Composable `auth.ChainAdapters`, RFC 9728 `WWW-Authenticate` challenges (`auth.NewMCPBearerChallenge`).
   - One-time `SignedConfirmationTicket` bound to `(jti, subject, tool, sha256(canonical_args), exp)` with pluggable `auth.NonceStore` replay protection (`InMemoryNonceStore` provided).
   - Dynamic `tools/list` filtering hides tools when the caller's token lacks `RequiredScopes`.
   - Structured MCP recovery hints (`error_code: "confirmation_required"`) and sanitized HTTP/MCP errors.
4. **Native W3C Trace Context, Core Audit & BFF `StepObserver`**:
   - Zero-dependency `pkg/tracectx` handles `traceparent` / `tracestate` and parent/child `span_id` propagation across HTTP/MCP, parallel gRPC fan-out, and Core Audit — 100% wire-compatible with OpenTelemetry.
   - `authz.WithAuditSink` records every Core allow/deny decision; `BFF.Observer` (`runtime.StepObserver`) tracks per-step latency and `Degraded: true` fallback events on `on_error: optional` steps.

---

## Quickstart

```bash
# 1. Validate Web & MCP Surface Specs (supports .proto dirs or buf build .binpb files)
make validate

# 2. Generate reflection-free Go BFF code and OpenAPI 3.1 spec
make gen openapi

# 3. Check for breaking surface contract changes
make breaking

# 4. Run full race-enabled unit, golden, and E2E tests
make test

# 5. Run the multi-surface gRPC (h2c) demo (Web ES384 + MCP ML-DSA-65 PQC + Audit Trail)
make demo
```

See [docs/architecture.md](docs/architecture.md) for the full design RFC.

---

## Repository Layout

- `proto/facet/authz/v1/` — `Principal` (RFC 8693 `act`), `(facet.authz.v1.rule)`, and `CapabilityService` gRPC definition
- `schemas/surface.v1.schema.json` — JSON Schema Draft 2020-12 for Surface Spec IDE autocomplete & validation
- `pkg/tracectx/` — Zero-dependency W3C Trace Context (`traceparent`/`tracestate` + child spans)
- `pkg/auth/` — Zero-crypto-dep ES384 keys, 3h `RotatingKeyManager`, JWKS & `RemoteJWKSProvider` (`Warmup`/`Ready`), `LocalTokenExchanger`, `Verifier`, `ChainAdapters`, RFC 9728 `ChallengeError`, one-time `SignedConfirmationTicket` + `NonceStore`
- `pkg/auth/pqc/` — Opt-in post-quantum ML-DSA-65 (`cloudflare/circl`) registration package
- `pkg/authz/` — Core gRPC Interceptor (Default-Deny, AI Policy, Context Witness Guard, `AuditSink`), `CapabilityServer`, pluggable `Authorizer`
- `pkg/runtime/` — Native gRPC (`h2c`), HTTP (`ValidationError`, sanitized errors, query parsers), MCP JSON-RPC 2.0 (dynamic `tools/list`, confirmation hints), `StepObserver`
- `internal/spec/`, `internal/compiler/`, `internal/codegen/`, `internal/breaking/` — Spec parser, `.proto`/`.binpb` + `cel-go` compiler, Go & OpenAPI 3.1 generators (with Golden tests), breaking-change checker
- `cmd/facet/` — `facet validate`, `facet gen`, `facet openapi`, `facet breaking` CLI
- `examples/commerce/` — Commerce Core gRPC + Web BFF (ES384, validation, OpenAPI 3.1, `webcustom` Escape Hatch) + MCP Server (ML-DSA-65 PQC, `max_items`, one-time tickets) + E2E tests

---

## License

Apache-2.0
