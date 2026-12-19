# Facet Architecture & Design RFC

Facet is a Go + Buf compiler and lightweight runtime that projects a single **Protobuf Core** (owning consistent business logic and authorization) into multiple **type-safe, authz-enforced BFF surfaces** — Web, Mobile, External API, Internal gRPC, and MCP (Model Context Protocol for AI Agents).

---

## 1. Core Design Principles

1. **Core `.proto` stays pure**: Core protobuf files describe domain RPCs and minimal Core authorization contracts (`facet.authz.v1.rule`). They never accumulate Web UI routing, Mobile payload quirks, or MCP prompt hints.
2. **Protocol transcoding is not enough**: Real BFFs differ in **granularity** (bundling multiple Core RPCs), **field visibility** (strict whitelisting and token/payload pruning for MCP & External APIs), **auth termination**, and **AI delegation policies**.
3. **Compile-time safety over runtime surprises**: Surface Specs are statically compiled against the Core Protobuf `FileDescriptorSet` via `protocompile` + `cel-go`:
   - Field typos and type mismatches fail at build time.
   - Step dependency graphs (DAGs) are validated for cycles and partitioned into parallel `errgroup` waves at compile time.
   - **Authz surface violations fail at compile time** (e.g., an MCP surface calling an RPC whose required scope exceeds `scope_ceiling`, or omitting `require_confirmation: true` for a `REQUIRE_CONFIRMATION` RPC).
4. **Readable, reflection-free Go output**: Facet generates idiomatic Go code that plugs into standard `net/http` and `connectrpc.com/connect`, rather than hiding behavior inside a black-box proxy.

---

## 2. Two-Layer Architecture

```text
proto/examples/commerce/v1/commerce.proto        (Core Domain + facet.authz.v1.rule)
        │
        ├──(protocompile FileDescriptorSet)──▶ [ facet compiler + cel-go ]
        │                                                ▲
        │                                                │
surfaces/web.surface.yaml  ──────────────────────────────┤
surfaces/mcp.surface.yaml  ──────────────────────────────┘
        │
        ▼
  Generated Go BFFs (zero-reflection errgroup DAGs + View projections + MCP/HTTP handlers)
        │
        │  X-Facet-Internal-Token (Ed25519 short-lived JWT, RFC 8693 `act` delegation)
        ▼
  Core Interceptor (Default-Deny + Scope + AI Agent Policy + Context Witness Guard)
        │
        ▼
  Core Business Logic + Pluggable Authorizer (OpenFGA / SpiceDB / Cedar / Custom)
```

---

## 3. Token Exchange & Unified Principal

Every BFF terminates its surface-specific authentication (Web session cookie, Mobile OAuth2/DPoP, External API Key, MCP OAuth 2.1) and exchanges it for a **unified short-lived internal token** (`Principal`):

- `sub`: Resource subject (e.g., `user:u_123`).
- `act`: Acting entity / delegation chain (RFC 8693 semantics — e.g., `agent:claude-desktop` acting on behalf of `user:u_123`).
- `surface`: Pinned to the issuing BFF's signing key (`web`, `mobile`, `mcp`, `external`, `internal`). An `mcp` signing key can **never** mint a `web` or `internal` token.
- `scopes`: **Attenuated** to `granted_scopes ∩ surface.scope_ceiling`.
- `assurances`: Edge-verified guarantees such as `mfa` or `user_confirmed` (human-in-the-loop confirmation for destructive MCP tools).

---

## 4. Core Authorization & Context Witness Guard

Core evaluates every request as an intersection:

$$\text{Allowed} = \text{TokenScope}(\text{scopes}, \text{action}) \;\land\; \text{ResourceAuthz}(\text{sub}, \text{tenant}, \text{action}, \text{resource}) \;\land\; \text{ActorPolicy}(\text{act}, \text{assurance})$$

To eliminate the most dangerous class of backend bugs ("forgot to check ownership in a new RPC"), Facet enforces a **Context Witness Guard**:

1. Every Core RPC declares `option (facet.authz.v1.rule)` with `resource_check: RESOURCE_CHECK_REQUIRED` (default-deny rejects undeclared RPCs).
2. The Core Interceptor attaches a mutable witness to `ctx`.
3. Calling `authz.Require(ctx, resource, action)` executes the pluggable `Authorizer` and marks the witness satisfied.
4. If the handler returns without error while the witness is still unchecked, the interceptor **discards the response and returns an internal error**.

---

## 5. Edge Auth Adapters & Cryptographic Confirmation

- **`AuthAdapter` (`*http.Request`)**: Each surface plugs in its native authentication mechanism (Session Cookie, Mobile OIDC/DPoP, External API Key, MCP OAuth 2.1, or mTLS via `r.TLS`). Multiple schemes compose via `auth.ChainAdapters`.
- **RFC 9728 Challenges**: Returning `*auth.ChallengeError` propagates `WWW-Authenticate` headers on HTTP `401`, enabling automatic OAuth 2.1 discovery for MCP clients.
- **Cryptographic Confirmation (`ConfirmationVerifier`)**: Destructive MCP tools never trust agent self-assertion. `SignedConfirmationTicket` verifies an Ed25519-signed host/IdP ticket bound to `(subject, tool_name, sha256(canonical_args), exp)` before promoting `AssuranceUserConfirmed`.
- **Per-Operation Auth Modes**: Operations support `auth: required | optional | public`. Compile-time checks prevent `public` operations from calling authenticated Core RPCs.

---

## 6. Escape Hatch (`handler: custom`)

When an operation requires imperative logic beyond declarative DAG steps (e.g., partial-failure batch processing), set `handler: custom` in the Surface Spec. Facet generates a typed `CustomHandlers` interface and wires it into `NewBFF(...)` so routing, schemas, auth adapters, token exchange, and error handling remain uniform while the body is written in plain Go.

