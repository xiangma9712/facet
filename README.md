# Facet

**Compile a single Buf/Protobuf Core into type-safe, authz-enforced multi-surface BFFs (Web, Mobile, External API, and MCP) in Go.**

> **Status:** Early PoC / Working Prototype

Facet lets a Core service own consistent **Business Logic** and **Authorization**, while declaratively projecting that Core onto multiple client surfaces — each with its own RPC granularity, field visibility, authentication termination, and AI agent delegation policy.

```text
proto/examples/commerce/v1/commerce.proto   (Pure Core RPCs + facet.authz.v1.rule)
        │
        ├──(protocompile FileDescriptorSet)──▶ [ facet compiler + cel-go ]
        │                                                 ▲
surfaces/web.surface.yaml  ───────────────────────────────┤
surfaces/mcp.surface.yaml  ───────────────────────────────┘
        │
        ▼
  Generated Go BFFs (zero-reflection errgroup DAGs + View projections + HTTP / MCP)
        │
        │  X-Facet-Internal-Token (Ed25519 short-lived JWT, RFC 8693 `act` delegation)
        ▼
  Core Interceptor (Default-Deny + Scope + AI Agent Policy + Context Witness Guard)
        │
        ▼
  Core Business Logic + Pluggable Authorizer (OpenFGA / SpiceDB / Cedar / Custom)
```

---

## Why Facet?

Protocol transcoders (`grpc-gateway`, `vanguard`, 1:1 `protoc-gen-mcp`) solve transport conversion, but real multi-surface BFFs face four deeper problems:

1. **Different Granularity (RPC Bundling)**: Web/Mobile need 1-request screen aggregation and UI capability flags (`can_cancel`); MCP agents need coarse-grained, token-efficient tools instead of dozens of fine-grained RPCs.
2. **Strict Field Projection**: Internal fields (`internal_margin_bps`, `ssn_last4`) must never accidentally leak when Core `.proto` messages evolve. Facet enforces **whitelist `pick` Views** and conditional field redaction (`when: auth.has_scope('pii:read')`).
3. **Unified Auth via Edge Token Exchange**: Every BFF terminates its surface-specific auth (Session Cookie, Mobile OAuth, API Key, MCP OAuth 2.1) and exchanges it for a **short-lived Ed25519 internal token** carrying RFC 8693 `act` delegation, surface pinning, and **scope attenuation** (`granted ∩ scope_ceiling`).
4. **Compile-time + Runtime Authz Guarantees**:
   - **Compile-time**: `facet` statically checks every CEL expression against Core Protobuf descriptors, builds parallel `errgroup` DAG waves (detecting cycles), and **fails the build** if a surface calls an RPC outside its `scope_ceiling` or violates an RPC's `AI_AGENT_POLICY`.
   - **Runtime (Context Witness Guard)**: Core RPCs marked `RESOURCE_CHECK_REQUIRED` are guarded by a Context Witness — if a handler returns without calling `authz.Require(ctx, ...)`, the interceptor discards the response and blocks the leak.

---

## Quickstart

```bash
# 1. Validate Web & MCP Surface Specs against Core .proto files (CEL + DAG + Authz checks)
make validate

# 2. Generate reflection-free Go BFF code
make gen

# 3. Run unit + end-to-end tests (compiler checks, Web BFF, MCP, Token Exchange, Context Witness)
make test

# 4. Run the interactive multi-surface PoC demo (Core + Web BFF + MCP Server)
make demo
```

---

## Example

### 1. Core Proto (`proto/examples/commerce/v1/commerce.proto`)
Core declares only domain types and minimal authorization rules — never HTTP routes or MCP prompts:

```protobuf
service OrderService {
  rpc CancelOrder(CancelOrderRequest) returns (CancelOrderResponse) {
    option (facet.authz.v1.rule) = {
      scope: "orders:cancel"
      resource_check: RESOURCE_CHECK_REQUIRED
      ai_agent_policy: AI_AGENT_POLICY_REQUIRE_CONFIRMATION
    };
  }
}
```

### 2. Surface Spec (`examples/commerce/surfaces/mcp.surface.yaml`)
Bundle 3 Core RPCs into a single coarse-grained MCP tool with strict field whitelisting and scope ceiling enforcement:

```yaml
version: v1
surface: mcp
package: mcpbff
transport: { type: mcp }

auth:
  adapter: mcp_oauth2
  exchange: local_ed25519
  scope_ceiling: ["orders:read", "orders:cancel", "customers:read", "shipping:read"]

views:
  OrderBrief:
    source: examples.commerce.v1.Order
    pick:
      id: id
      status: status
      total_cents: total_amount.cents
      currency: total_amount.currency

operations:
  - name: get_order_overview
    description: "Get a concise summary of an order including customer display name and shipping status."
    mcp: { read_only: true }
    input: { order_id: string }
    steps:
      - id: order
        call: examples.commerce.v1.OrderService/GetOrder
        with: { id: "input.order_id" }
      - id: customer
        call: examples.commerce.v1.CustomerService/GetCustomer
        with: { id: "steps.order.order.customer_id" } # depends on order -> Wave 1
      - id: shipping
        call: examples.commerce.v1.ShippingService/GetShippingStatus
        with: { order_id: "input.order_id" }          # independent -> parallel with order in Wave 0
        timeout: 800ms
        on_error: optional
    output:
      order: { view: OrderBrief, from: "steps.order.order" }
      customer_name: "steps.customer.customer.display_name"
      shipping_state: "has(steps.shipping.shipping) ? steps.shipping.shipping.state : 'UNKNOWN'"
```

### 3. Escape Hatch (`handler: custom`) & Per-Operation Auth Modes
For complex orchestration (such as partial-success batch operations) or public/optional-auth endpoints, declare `handler: custom` in the Surface Spec:

```yaml
  - name: bulk_cancel_orders
    http: { method: POST, path: /api/orders/bulk-cancel }
    auth: required          # required (default) | optional | public
    handler: custom
    input: { order_ids: string[], reason: string }
    output: { cancelled_count: int64, failed_ids: string[] }
```

Facet generates a typed `CustomHandlers` interface while still owning HTTP/MCP routing, `ChainAdapters`, RFC 9728 `WWW-Authenticate` challenges, `SignedConfirmationTicket` verification, and Ed25519 Token Exchange into Core.

See [docs/architecture.md](docs/architecture.md) for the full design RFC.

---

## Repository Layout

- `proto/facet/authz/v1/` — Unified `Principal` (RFC 8693 `act` delegation) and `(facet.authz.v1.rule)` protobuf options
- `pkg/auth/` — Edge `AuthAdapter`, `ChainAdapters`, RFC 9728 `ChallengeError`, Ed25519 `SignedConfirmationTicket`, local Ed25519 `TokenExchanger`, `Verifier` (surface pinning + scope ceiling), Connect outbound token propagation
- `pkg/authz/` — Core Connect Interceptor (Default-Deny, AI Agent Policy, Context Witness Guard) and pluggable `Authorizer` / `EvaluateCapabilities`
- `pkg/runtime/` — Lightweight HTTP and MCP (JSON-RPC 2.0) runtime adapters with `WWW-Authenticate` and `ConfirmationVerifier` support
- `internal/spec/`, `internal/compiler/`, `internal/codegen/` — Surface Spec parser, `protocompile` + `cel-go` static validator & DAG wave planner, and Go code generator (including Escape Hatch `CustomHandlers`)
- `cmd/facet/` — `facet validate` and `facet gen` CLI
- `examples/commerce/` — End-to-end Commerce Core + generated Web BFF (with `webcustom` Escape Hatch) + generated MCP Server + integration tests

---

## License

Apache-2.0
