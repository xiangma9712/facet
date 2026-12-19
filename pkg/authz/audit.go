package authz

import (
	"context"
	"time"

	"github.com/xiangma9712/facet/pkg/auth"
)

// AuditEvent captures a uniform, cross-surface audit record emitted by the Core Interceptor
// for every RPC invocation (both allowed and denied).
type AuditEvent struct {
	Timestamp    time.Time      `json:"timestamp"`
	TraceID      string         `json:"trace_id,omitempty"`
	SpanID       string         `json:"span_id,omitempty"`
	ParentSpanID string         `json:"parent_span_id,omitempty"`
	Procedure    string         `json:"procedure"`
	Surface      auth.Surface   `json:"surface,omitempty"`
	Subject      string         `json:"subject,omitempty"`
	ActorID      string         `json:"actor_id,omitempty"`
	ActorKind    auth.ActorKind `json:"actor_kind,omitempty"`
	TenantID     string         `json:"tenant_id,omitempty"`
	TokenID      string         `json:"token_id,omitempty"`
	Allowed      bool           `json:"allowed"`
	ErrorCode    string         `json:"error_code,omitempty"`
	Duration     time.Duration  `json:"duration_ns"`
}

// AuditSink receives Core audit events (plug in slog, SIEM, or OpenTelemetry spans).
type AuditSink interface {
	Record(ctx context.Context, evt AuditEvent)
}

// AuditSinkFunc adapts a plain function to AuditSink.
type AuditSinkFunc func(ctx context.Context, evt AuditEvent)

func (f AuditSinkFunc) Record(ctx context.Context, evt AuditEvent) {
	f(ctx, evt)
}
