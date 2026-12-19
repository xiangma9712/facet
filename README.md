# Facet

**Compile a single Buf/Protobuf Core into type-safe, authz-enforced multi-surface BFFs (Web, Mobile, External API, and MCP) in Go.**

> **Status:** Early PoC / Working Prototype

Facet lets a Core gRPC service own consistent **Business Logic** and **Authorization**, while declaratively projecting that Core onto separate-process BFF surfaces — each with its own RPC granularity, field visibility, edge authentication, signing algorithm (**ES384 default**, **ML-DSA-65 PQC opt-in**, 3-hour automatic key rotation via JWKS), and AI agent delegation policy.

```text
proto/examples/commerce/v1/commerce.proto   (Pure Core RPCs + facet.authz.v1.rule)
        │
        ├──(protocompile FileDescriptorSet)──▶ [ facet compiler + cel-go ]
        │                                                 ▲
surfaces/web.surface.yaml  ───────────────────────────────┤
surfaces/mcp.surface.yaml  ───────────────────────────────┘
        │
        ├─▶ Generated Go BFFs (zero-reflection errgroup DAGs + View/List projections + Escape Hatch)
        ├─▶ OpenAPI 3.1 YAML (`facet openapi`) & Surface Breaking Checks (`facet breaking`)
        │
        │   Native gRPC (HTTP/2 h2c) + X-Facet-Internal-Token
        │   (ES384 default / ML-DSA-65 PQC opt-in, kid + 3h auto-rotation + Remote JWKS)
        ▼
  Core gRPC Server (Default-Deny + Scope + AI Policy + Context Witness Guard + AuditSink)
        │
        ├─▶ Core Domain Services (OrderService, CustomerService, ShippingService)
        └─▶ facet.authz.v1.CapabilityService (Remote UI capability evaluation over gRPC)
```

---

## Key Capabilities

1. **RPC Bundling (DAG Waves) & Repeated View Projections**:
   - Statically analyzes `steps.<id>` CEL references into parallel `errgroup` waves.
   - Enforces **whitelist `pick` Views** for both single messages and `repeated` slices (`max_items` capping for MCP LLM token budgets) plus conditional redaction (`when: auth.has_scope('pii:read')`).
   - Supports HTTP path, query (`GET /api/orders?status=CONFIRMED&limit=1`), header (`Idempotency-Key`), and JSON body bindings.
2. **Separate-Process BFF ↔ Core over Native gRPC + Rotating Key Token Exchange**:
   - **ES384 (ECDSA P-384 / SHA-384)** is the default signing algorithm; **ML-DSA-65 (NIST FIPS 204 PQC)** is opt-in per surface (`auth.WithAlgorithm(auth.AlgMLDSA65)`).
   - Every BFF runs a `RotatingKeyManager` (**3-hour automatic rotation** with key overlap + `/.well-known/jwks.json`), and Core verifies tokens via `RemoteJWKSProvider` (auto-refreshing on unknown `kid`), pinning each issuer to its `Surface`, `ScopeCeiling`, and `AllowedAlgs`.
   - Separate-process BFFs evaluate UI capabilities via Core's `facet.authz.v1.CapabilityService` over gRPC — never touching Core's DB or policy engine directly.
3. **Edge Auth & Agent Security**:
   - Composable `auth.ChainAdapters` (Cookie / OIDC / API Key / MCP OAuth 2.1 / mTLS via `r.TLS`).
   - RFC 9728 `WWW-Authenticate` challenge errors (`auth.NewMCPBearerChallenge`).
   - Cryptographic `SignedConfirmationTicket` bound to `(subject, tool, sha256(canonical_args), exp)` + structured MCP recovery hints (`error_code: "confirmation_required"`).
   - Sanitized HTTP/MCP errors (`CodeInternal` details never leak; every response carries W3C `traceparent` and error payloads include `trace_id`/`span_id`).
4. **Compile-Time & Runtime Authz Guarantees + Cross-Surface Audit**:
   - **Compile-time**: Catches CEL typos/type mismatches, DAG cycles, `scope_ceiling` violations, `AI_AGENT_POLICY` violations, and `auth: public` operations calling authenticated Core RPCs.
   - **Runtime**: Core Interceptor enforces Default-Deny, **Context Witness Guard** (blocks responses if `RESOURCE_CHECK_REQUIRED` handlers forget `authz.Require`), propagates native **W3C Trace Context (`traceparent`/`tracestate` + child spans)** without requiring OpenTelemetry opt-in, and emits unified `AuditEvent`s via `authz.WithAuditSink`.
5. **Escape Hatch (`handler: custom`), OpenAPI 3.1, and `facet breaking`**:
   - Operations marked `handler: custom` emit a typed `CustomHandlers` interface while keeping routing, auth, Token Exchange, and OpenAPI generation managed by Facet.
   - `facet openapi` emits OpenAPI 3.1.0 YAML for client SDK generation; `facet breaking` catches breaking surface contract changes in CI.

---

## Quickstart

```bash
# 1. Validate Web & MCP Surface Specs against Core .proto files
make validate

# 2. Generate reflection-free Go BFF code and OpenAPI 3.1 spec
make gen
make openapi

# 3. Run surface breaking-change checks
make breaking

# 4. Run full race-enabled unit + E2E test suite
make test

# 5. Run the multi-surface gRPC (h2c) demo (Web ES384 + MCP ML-DSA-65 PQC + Audit Trail)
make demo
```

See [docs/architecture.md](docs/architecture.md) for the full design RFC.

---

## Repository Layout

- `proto/facet/authz/v1/` — `Principal` (RFC 8693 `act`), `(facet.authz.v1.rule)`, and `CapabilityService` gRPC definition
- `pkg/tracectx/` — Zero-dependency W3C Trace Context (`traceparent`/`tracestate` parsing, root/child span hierarchy, HTTP/gRPC header propagation; 100% wire-compatible with OpenTelemetry)
- `pkg/auth/` — ES384 & ML-DSA-65 (PQC) keys, 3h `RotatingKeyManager`, JWKS handler & `RemoteJWKSProvider`, `LocalTokenExchanger`, `Verifier`, `ChainAdapters`, RFC 9728 `ChallengeError`, `SignedConfirmationTicket`
- `pkg/authz/` — Core gRPC Interceptor (Default-Deny, AI Agent Policy, Context Witness Guard, `AuditSink`), `CapabilityServer`, pluggable `Authorizer`
- `pkg/runtime/` — Native gRPC (`h2c`) helpers, HTTP runtime (W3C Trace Context, sanitized errors, query parsers), MCP JSON-RPC 2.0 server with structured recovery hints
- `internal/spec/`, `internal/compiler/`, `internal/codegen/`, `internal/breaking/` — Surface Spec parser, `protocompile` + `cel-go` compiler, Go & OpenAPI 3.1 generators, surface breaking-change checker
- `cmd/facet/` — `facet validate`, `facet gen`, `facet openapi`, `facet breaking` CLI
- `examples/commerce/` — Commerce Core gRPC server + Web BFF (ES384 + OpenAPI 3.1 + `webcustom` Escape Hatch) + MCP Server (ML-DSA-65 PQC + `max_items` cap) + E2E tests

---

## License

Apache-2.0
