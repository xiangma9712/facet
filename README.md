# Facet (`facet-go`)

**A Protobuf-driven exposure-policy compiler, default-deny field projector, and CI governance auditor for Go + Buf — projecting one Core gRPC service safely onto Web, External API, and MCP.**

[Overview Site](https://xiangma9712.github.io/facet/) · [Architecture RFC](docs/architecture.md) · [llms.txt](llms.txt)

> **Status:** Early PoC / Working Prototype

Existing Go/Protobuf stacks handle schema linting (`Buf`), transport transcoding (`ConnectRPC`, `gRPC-Gateway`), and call-level policy decisions (`OPA`, `Cerbos`, `Cedar`, `OpenFGA`), yet leave a critical gap: preventing **authorization drift**, **accidental PII leaks**, and **unsafe 1:1 RPC exposure to AI agents (MCP)** across surfaces.

Facet fills that gap without forcing you to replace your existing auth, tracing, gateway, or MCP stack. Keep one presentation-agnostic Core gRPC service for business logic and authorization, and compile declarative `*.surface.yaml` specs against `.proto` or `buf build .binpb` descriptors to enforce **default-deny field allowlists**, **sensitivity rules**, **multi-RPC DAG bundling**, and **backend-enforced MCP guardrails** at build time.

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
        ├─▶ Level 2: Thin Core Authz Guard (`pkg/authz` Connect + `pkg/authz/grpc` + `WithPrincipalExtractor`)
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

## How Facet Compares (and Composes) with Existing Tools

Facet is designed to **compose with** your existing Protobuf, gateway, PDP, and MCP stack — especially at **Level 1** (`facet audit` + `facet gen -client minimal` with zero runtime dependencies).

| Tool / Layer | Primary Role | What It Doesn't Cover | How Facet Composes or Differs |
| :--- | :--- | :--- | :--- |
| **Buf & Protovalidate** | Schema management, linting, breaking checks, and input validation on `.proto` | Cross-surface field exposure policies, response allowlists, or MCP tool curation | Facet compiles directly from `.proto` dirs or `buf build -o core.binpb`, adding cross-surface sensitivity checks and `facet audit -against` PR exposure diffs. |
| **ConnectRPC / gRPC-Gateway / Envoy** | 1:1 protocol transcoding (gRPC ↔ HTTP/JSON/REST) | Multi-RPC DAG aggregation, strict response field allowlists, or unified Web + MCP contracts | Facet generates reflection-free Go BFF handlers (`errgroup` DAG waves + strict whitelist Views + OpenAPI 3.1) with `Connect` or zero-dep `-client minimal` targets. |
| **protoc-gen-go-mcp / grpc-mcp-gateway** | Mechanical 1:1 generation of MCP tools from Protobuf services | Curated intent-level tool bundling, `max_items` token caps, sensitivity enforcement, or two-phase confirmation flows | Facet curates intent-level MCP tools via `*.surface.yaml`, caps repeated outputs (`max_items`), blocks unguarded `PII`/`SECRET` fields at compile time, and emits `MCPToolDef` slices compatible with the **Official MCP Go SDK**. |
| **agentgateway / Envoy AI Gateway** | Edge MCP federation, routing, and call-level JWT/CEL policy | Response-field allowlisting or compile-time contract checks against Core Protobuf schemas | Gateways enforce call-level perimeter rules; Facet enforces what fields leave Core and verifies exposure contracts in CI before deploy. |
| **OPA / Cerbos / Cedar / OpenFGA / SpiceDB** | Authorization Policy Decision Points (RBAC, ABAC, ReBAC) | Generating surface DTOs, response field projection, or keeping Web/API/MCP contracts in sync | **Not a replacement.** Plug any PDP into Core via `authz.Authorizer` while Facet enforces compile-time exposure rules, field allowlists, and uniform Core PEP auditing. |

## Why External `surface.yaml` Instead of `exposed_to` Options in Core `.proto`?

A common pattern is annotating Core `.proto` messages directly with surface visibility flags (e.g., `exposed_to = [WEB, MCP]`). While simple at first, embedding presentation concerns into Core Protobuf contracts couples domain evolution to every consumer surface: adding a Mobile or MCP-specific view forces edits to Core `.proto` files, and 1:1 message annotations cannot express multi-RPC bundling or per-surface pagination caps.

Facet draws a clean boundary:
- **Core `.proto` owns domain semantics and security invariants only:** `(facet.authz.v1.rule)` for authorization/AI policy and `(facet.authz.v1.sensitivity)` for data classification (`SECRET`, `INTERNAL`, `PII`).
- **`*.surface.yaml` owns surface projections:** which RPCs are bundled into an operation, which exact fields are allowlisted per surface, `max_items` token budgets for MCP, HTTP caching/headers, and OpenAPI/MCP schemas.

Because Facet compiles directly from a binary `FileDescriptorSet` (`buf build -o core.binpb`), platform and surface teams can even live in separate repositories while still failing CI whenever Core adds or reclassifies a sensitive field.

## Why Compile-Time Allowlist Projections Instead of Runtime `protoreflect` Scrubbers?

Dynamic outbound interceptors that walk Protobuf responses via `protoreflect` and clear disallowed fields at runtime are useful as a backstop, but they carry reflection overhead and keep internal fields on the same wire/DTO type — meaning any misconfigured rule or omitted tag fails open in production.

Facet takes a **default-deny, compile-time projection** approach:
- Surface views are strict **whitelist pick projections**. When Core evolves and adds `internal_margin_bps` or `ssn_last4`, those fields are never projected onto Web, External API, or MCP unless explicitly allowlisted in `surface.yaml`.
- `facet gen -client minimal` emits plain, reflection-free Go structs and mapping functions with **zero imports of `facet/pkg/*`**. Reviewers can inspect the exact generated Go code in a PR, and teams can eject at any time without runtime lock-in.
- `facet audit -against old.yaml -spec new.yaml -format markdown` produces a PR-diffable **exposure manifest** covering Core RPC authz coverage, leaf-field data lineage, unannotated sensitive fields, unguarded PII, and unbounded MCP lists.

## Why MCP Tool Annotations Aren't Enough: Backend-Enforced AI Guardrails

MCP tool annotations (`readOnlyHint`, `destructiveHint`, etc.) and elicitation prompts are **advisory** — clients can ignore them, and an LLM asserting that a user approved an action is never a cryptographic proof of approval.

Facet enforces AI agent boundaries inside the backend and compiler rather than trusting the model or client:
- **Curated, bounded tools:** Only operations explicitly declared in `mcp.surface.yaml` are exposed, with `max_items` capping repeated outputs for token budgets and dynamic `tools/list` filtering hiding tools outside the caller's scopes.
- **Delegated actor identity:** Core understands RFC 8693 actor delegation (`Principal.act`), distinguishing a human user from an AI agent acting on their behalf so `scope_ceiling` and `AI_AGENT_POLICY` (`DENY` / `REQUIRE_CONFIRMATION`) apply uniformly.
- **Two-phase confirmation bound to payload hash:** High-risk mutations require a short-lived, single-use `SignedConfirmationTicket` bound to `(jti, subject, tool, sha256(canonical_args), exp)` with `NonceStore` replay protection — rejecting modified arguments, replayed tokens, or model self-approval.

---

## Non-Goals

- **Not a generic API Gateway or arbitrary external REST aggregator**: External integrations belong behind a Core domain gRPC adapter (Anti-Corruption Layer) or inside a `handler: custom` Escape Hatch.
- **Not an Authorization Engine or Identity Provider**: Plug in OpenFGA, SpiceDB, Cedar, Casbin, or SQL via `authz.Authorizer`, and Cookie/OIDC/API Key/MCP OAuth 2.1/mTLS via `auth.AuthAdapter`, `runtime.RequestAuthenticator`, or `authz.WithPrincipalExtractor`.

---

## Level 1 in 15 Lines: Surface Spec & CI Audit Output

Excerpt from [`examples/commerce/surfaces/mcp.surface.yaml`](examples/commerce/surfaces/mcp.surface.yaml):

```yaml
views:
  OrderBrief:
    source: examples.commerce.v1.Order
    pick: { id: id, status: status, total_cents: total_amount.cents, currency: total_amount.currency }
operations:
  - name: list_orders
    mcp: { read_only: true }
    steps: [{ id: list, call: examples.commerce.v1.OrderService/ListOrders, with: { status: "input.status" } }]
    output: { orders: { view: OrderBrief, from: "steps.list.orders", max_items: 2 }, next_cursor: "steps.list.next_cursor" }
  - name: cancel_order
    mcp: { destructive: true, require_confirmation: true }
    steps: [{ id: res, call: examples.commerce.v1.OrderService/CancelOrder, with: { id: "input.order_id", reason: "input.reason" } }]
    output: { order: { view: OrderBrief, from: "steps.res.order" } }
```

Excerpt from `facet audit -proto proto -spec examples/commerce/surfaces/web.surface.yaml -spec examples/commerce/surfaces/mcp.surface.yaml -format markdown`:

```markdown
## Facet Audit Report
- **Core RPC Authz Coverage:** `6/6`  |  **Field Exposures Tracked:** `34`  |  **Findings:** `0`

| Service | Method | Rule | Scope | AI Policy |
|---|---|---|---|---|
| `examples.commerce.v1.OrderService` | `CancelOrder` | OK | `orders:cancel` | `AI_AGENT_POLICY_REQUIRE_CONFIRMATION` |
| `examples.commerce.v1.OrderService` | `DeleteOrderPermanently` | OK | `orders:admin_delete` | `AI_AGENT_POLICY_DENY` |

| Core Field | Sensitivity | Surface | Operation | Output | Guarded |
|---|---|---|---|---|---|
| `examples.commerce.v1.Customer.email` | `PII` | `web` | `get_order_page` | `customer_email` | yes |
```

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

# 6. Run full Go 1.27.5 checks (validate, audit, check-deps, vet, lint, modernize, vulncheck, race tests, breaking)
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
- `site/` — Single-file static landing page published via GitHub Pages (`https://xiangma9712.github.io/facet/`)
- `llms.txt` — Concise index of CLI flags, modules, and Level 1 workflow for coding agents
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
