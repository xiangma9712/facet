# Facet

**A golden path for building presentation-agnostic Core components in Go + Buf — and projecting them safely onto Web, Mobile, External API, and MCP.**

> **Status:** Early PoC / Working Prototype

Facet embodies one architectural conviction: **build a single, presentation-agnostic Core gRPC component** that owns consistent Business Logic and Authorization, and let a thin declarative Surface layer handle RPC bundling, field whitelisting, sensitivity enforcement, and AI agent delegation — without forcing you to replace your existing auth, tracing, or MCP stack.

```text
proto/examples/commerce/v1/commerce.proto   (Pure Core RPCs + facet.authz.v1.rule + sensitivity)
   or core.binpb from `buf build -o`
        │
        ├──(protocompile / FileDescriptorSet)──▶ [ facet compiler + cel-go ]
        │                                                 ▲
surfaces/web.surface.yaml  ───────────────────────────────┤  (+ JSON Schema IDE autocomplete)
surfaces/mcp.surface.yaml  ───────────────────────────────┘
        │
        ├─▶ Level 1: `facet validate` / `facet audit` / `facet breaking` / `facet openapi`
        │            & `facet gen -client minimal` (zero facet/pkg/* or connect deps!)
        │
        ├─▶ Level 2: Thin Core gRPC Interceptor (`pkg/authz` + `WithPrincipalExtractor`)
        │            (Default-Deny, Scope, AI Policy, Context Witness Guard, AuditSink)
        │
        └─▶ Level 3: Opt-in Reference Stack (`pkg/auth` ES384 / opt-in `pkg/auth/pqc` ML-DSA-65,
                     3h JWKS rotation, one-time ConfirmationTicket, `pkg/runtime`, `pkg/tracectx`)
```

---

## Progressive Adoption (Start Light, Grow Safely)

You do **not** have to adopt Facet all at once:

1. **Level 1 — Static Governance & Zero-Lock-In Codegen (5 minutes, zero runtime deps)**
   - Run `facet validate`, `facet audit`, `facet breaking -format markdown`, and `facet openapi` against your existing `.proto` directory or `buf build` `.binpb`.
   - Generate reflection-free Go BFFs with **`facet gen -client minimal`**: zero imports of `facet/pkg/*` or `connectrpc.com/connect`, pure Go client interfaces (compatible with `google.golang.org/grpc`, Connect, or mocks), stdlib `net/http` routing, and framework-agnostic `MCPToolDef` slices ready for the official MCP Go SDK.
2. **Level 2 — Thin Core Authz Guard (bring your own SPIFFE / OIDC / mTLS)**
   - Annotate Core RPCs with `(facet.authz.v1.rule)` and fields with `(facet.authz.v1.sensitivity)`.
   - Powered by the transport-agnostic `authz.Engine`: plug `authz.NewCoreInterceptorWithExtractor(extractor, authorizer, resolver)` into **Connect**, or import the optional submodule `github.com/xiangma9712/facet/pkg/authz/grpc` (`authzgrpc.NewUnaryServerInterceptorWithExtractor`, `authzgrpc.NewUnaryClientInterceptor`) for standard **`google.golang.org/grpc`** servers and clients — **no Facet signing keys or token format required**.
3. **Level 3 — Opt-in Reference Stack (batteries included for new services)**
   - Use `pkg/auth` (zero-external-dep **ES384** default; opt-in **ML-DSA-65 PQC** via `_ "github.com/xiangma9712/facet/pkg/auth/pqc"`), 3-hour `RotatingKeyManager`, `RemoteJWKSProvider`, RFC 9728 `ChallengeError`, one-time `SignedConfirmationTicket` + `NonceStore`, and zero-dep W3C `pkg/tracectx`.

---

## Why Facet? (The Golden Path)

- **Compile-time policy & sensitivity enforcement**: `scope_ceiling`, `AI_AGENT_POLICY` (`DENY` / `REQUIRE_CONFIRMATION`), `auth: public` isolation, and `(facet.authz.v1.sensitivity)` (`SECRET`, `INTERNAL`, `PII`) are checked against Core Protobuf descriptors at build time.
- **Data Lineage & Governance (`facet audit`)**: Prints Core RPC authz coverage, a cross-surface field exposure matrix, and warnings for unannotated sensitive fields, unguarded PII, or unbounded MCP lists (`-format text|markdown|json`, `-strict`).
- **Zero accidental field leaks**: Views are strict whitelist `pick` projections (`internal_margin_bps`, `ssn_last4` never leak when Core evolves).
- **Single source of truth with an Escape Hatch**: Declarative input validation, `errgroup` DAG waves, `max_items` caps, OpenAPI 3.1, MCP JSON Schemas, and `facet breaking` (`-format markdown`) stay locked to one IR — with `handler: custom` whenever an operation genuinely needs imperative Go.

---

## Non-Goals

- **Not a generic API Gateway or arbitrary external REST aggregator**: External integrations belong behind a Core domain gRPC adapter (Anti-Corruption Layer) or inside a `handler: custom` Escape Hatch.
- **Not an Authorization Engine or Identity Provider**: Plug in OpenFGA, SpiceDB, Cedar, Casbin, or SQL via `authz.Authorizer`, and Cookie/OIDC/API Key/MCP OAuth 2.1/mTLS via `auth.AuthAdapter`, `runtime.RequestAuthenticator`, or `authz.WithPrincipalExtractor`.

---

## Quickstart

```bash
# 1. Run the Level 1 zero-dependency quickstart (no facet/pkg/* or connect imports!)
make quickstart

# 2. Validate Web & MCP Surface Specs (supports .proto dirs or buf build .binpb files)
make validate

# 3. Audit Core RPC authz coverage & leaf-field data lineage (supports -exclude-pkg and -against PR diff)
make audit
go run ./cmd/facet audit -proto proto -against old.yaml -spec new.yaml -format markdown

# 4. Generate Go BFF code (default Connect target + zero-dep `-client minimal`) & OpenAPI 3.1
make gen openapi

# 5. Check for breaking surface contract changes (supports -format markdown)
make breaking

# 6. Run full Go 1.27.5 checks (validate, audit, lint, modernize, vulncheck, race tests, breaking)
make check

# 7. Run the multi-surface gRPC (h2c) demo (Web ES384 + MCP ML-DSA-65 PQC + Audit Trail)
make demo
```

See [docs/architecture.md](docs/architecture.md) for the full design RFC and roadmap.

---

## Repository Layout

The repository uses a **5-module `go.work` workspace** (`.`, `cmd/facet`, `pkg/auth/pqc`, `pkg/authz/grpc`, `examples`). The root runtime module's `go.mod`/SBOM excludes `cloudflare/circl`, `cel-go`, `protocompile`, `yaml.v3`, and `google.golang.org/grpc` (enforced by `make check-deps`).

- `proto/facet/authz/v1/` — `Principal` (RFC 8693 `act`), `(facet.authz.v1.rule)`, `(facet.authz.v1.sensitivity)`, and `CapabilityService` gRPC definition
- `schemas/surface.v1.schema.json` — JSON Schema Draft 2020-12 for Surface Spec IDE autocomplete & validation
- `cmd/facet/` *(separate module)* — `facet validate`, `facet gen [-client connect|minimal]`, `facet openapi`, `facet audit [-exclude-pkg ...] [-against ...] [-format text|markdown|json] [-strict]`, `facet breaking [-format text|markdown]` CLI (install via `go install github.com/xiangma9712/facet/cmd/facet@latest` once tagged)
- `cmd/facet/internal/spec/`, `compiler/`, `codegen/`, `audit/`, `breaking/` — Spec parser, `.proto`/`.binpb` + `cel-go` compiler, Go (`connect` / `minimal` with `ErrorWriter`) & OpenAPI 3.1 generators (with Golden tests), leaf-field governance/lineage auditor with baseline diff, breaking-change checker
- `pkg/authz/` — Transport-agnostic `Engine`, Connect Core Interceptor (Default-Deny, AI Policy, Context Witness Guard, `AuditSink`, pluggable `WithPrincipalExtractor`), `CapabilityServer`, `Authorizer`
- `pkg/authz/grpc/` *(separate module)* — Standard `google.golang.org/grpc` unary server & client interceptors (`authzgrpc.NewUnaryServerInterceptor`, `NewUnaryServerInterceptorWithExtractor`, `NewUnaryClientInterceptor`)
- `pkg/auth/` — *(Opt-in reference stack)* Zero-crypto-dep ES384 keys, 3h `RotatingKeyManager`, JWKS & `RemoteJWKSProvider`, `LocalTokenExchanger`, `Verifier`, `ChainAdapters`, RFC 9728 `ChallengeError`, one-time `SignedConfirmationTicket` + `NonceStore`
- `pkg/auth/pqc/` *(separate module, opt-in PQC)* — NIST FIPS 204 ML-DSA-65 (`cloudflare/circl`) registration package
- `pkg/runtime/` — *(Opt-in helpers)* Native gRPC (`http.Protocols` / `h2c`), HTTP (`RequestAuthenticator`, `ValidationError`, sanitized errors), MCP JSON-RPC 2.0, `StepObserver`
- `pkg/tracectx/` — *(Opt-in zero-dep)* W3C Trace Context (`traceparent`/`tracestate` + child spans)
- `examples/` *(separate non-publishable module)*:
  - `examples/quickstart/` — Level 1 runnable demo using `-client minimal` (zero `facet/pkg/*` or `connectrpc.com/connect` imports, custom `Authenticator`, `HasScope`, and `ErrorWriter`)
  - `examples/commerce/` — Full Level 3 Commerce Core gRPC + Web BFF (ES384, validation, OpenAPI 3.1, `webcustom` Escape Hatch) + MCP Server (ML-DSA-65 PQC, `max_items`, one-time tickets) + E2E tests

---

## License

Apache-2.0
