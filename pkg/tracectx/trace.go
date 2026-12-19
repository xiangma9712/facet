package tracectx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

const (
	// TraceparentHeader is the W3C Trace Context header name.
	TraceparentHeader = "traceparent"
	// TracestateHeader is the W3C Trace Context vendor state header name.
	TracestateHeader = "tracestate"

	FlagSampled byte = 0x01
)

// SpanContext holds W3C Trace Context identifiers with zero OpenTelemetry dependency.
// It is 100% wire-compatible with OpenTelemetry, Envoy, and any W3C Trace Context consumer.
type SpanContext struct {
	TraceID      string // 32 lowercase hex characters (16 bytes, non-zero)
	SpanID       string // 16 lowercase hex characters (8 bytes, non-zero)
	ParentSpanID string // 16 lowercase hex characters of parent span (empty for root)
	TraceFlags   byte   // bit 0 = sampled
	TraceState   string // passthrough W3C tracestate header
}

// Valid reports whether sc has non-zero W3C trace_id and span_id lengths.
func (sc SpanContext) Valid() bool {
	return isValidHex(sc.TraceID, 32) && isValidHex(sc.SpanID, 16)
}

// Traceparent formats sc as a W3C Trace Context v00 traceparent header value:
// "00-<trace-id>-<span-id>-<flags>".
func (sc SpanContext) Traceparent() string {
	return fmt.Sprintf("00-%s-%s-%02x", sc.TraceID, sc.SpanID, sc.TraceFlags)
}

// ParseTraceparent parses a W3C Trace Context traceparent header ("00-<32hex>-<16hex>-<2hex>").
func ParseTraceparent(raw string) (SpanContext, bool) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, "-")
	if len(parts) < 4 {
		return SpanContext{}, false
	}
	version := strings.ToLower(parts[0])
	if len(version) != 2 || version == "ff" {
		return SpanContext{}, false
	}
	// Version 00 must have exactly 4 parts.
	if version == "00" && len(parts) != 4 {
		return SpanContext{}, false
	}

	traceID := strings.ToLower(parts[1])
	spanID := strings.ToLower(parts[2])
	flagsHex := strings.ToLower(parts[3])

	if !isValidHex(traceID, 32) || !isValidHex(spanID, 16) || len(flagsHex) != 2 {
		return SpanContext{}, false
	}
	flagsBytes, err := hex.DecodeString(flagsHex)
	if err != nil || len(flagsBytes) != 1 {
		return SpanContext{}, false
	}
	return SpanContext{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: flagsBytes[0],
	}, true
}

// NewRoot creates a fresh root SpanContext with cryptographically random trace_id and span_id.
func NewRoot() SpanContext {
	return SpanContext{
		TraceID:    randomNonZeroHex(16),
		SpanID:     randomNonZeroHex(8),
		TraceFlags: FlagSampled,
	}
}

// NewChild creates a child SpanContext sharing parent's TraceID, TraceFlags, and TraceState,
// with a fresh SpanID and ParentSpanID set to parent.SpanID.
func NewChild(parent SpanContext) SpanContext {
	if !parent.Valid() {
		return NewRoot()
	}
	return SpanContext{
		TraceID:      parent.TraceID,
		SpanID:       randomNonZeroHex(8),
		ParentSpanID: parent.SpanID,
		TraceFlags:   parent.TraceFlags,
		TraceState:   parent.TraceState,
	}
}

type spanContextKey struct{}

// WithSpanContext attaches sc to ctx.
func WithSpanContext(ctx context.Context, sc SpanContext) context.Context {
	return context.WithValue(ctx, spanContextKey{}, sc)
}

// FromContext retrieves the active SpanContext from ctx.
func FromContext(ctx context.Context) (SpanContext, bool) {
	sc, ok := ctx.Value(spanContextKey{}).(SpanContext)
	return sc, ok && sc.Valid()
}

// StartSpan derives a child span from the active SpanContext in ctx (or creates a root span
// if none is present) and returns the updated context and new SpanContext.
func StartSpan(ctx context.Context) (context.Context, SpanContext) {
	if parent, ok := FromContext(ctx); ok {
		child := NewChild(parent)
		return WithSpanContext(ctx, child), child
	}
	root := NewRoot()
	return WithSpanContext(ctx, root), root
}

// ExtractHeaders parses incoming W3C traceparent/tracestate headers and starts a child span
// for the current hop (or a fresh root span if no valid traceparent was sent).
func ExtractHeaders(ctx context.Context, h http.Header) (context.Context, SpanContext) {
	if h != nil {
		if incoming, ok := ParseTraceparent(h.Get(TraceparentHeader)); ok {
			incoming.TraceState = h.Get(TracestateHeader)
			child := NewChild(incoming)
			return WithSpanContext(ctx, child), child
		}
	}
	root := NewRoot()
	return WithSpanContext(ctx, root), root
}

// InjectHeaders writes the active SpanContext from ctx onto outgoing HTTP/gRPC headers.
func InjectHeaders(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	sc, ok := FromContext(ctx)
	if !ok {
		return
	}
	h.Set(TraceparentHeader, sc.Traceparent())
	if sc.TraceState != "" {
		h.Set(TracestateHeader, sc.TraceState)
	}
}

func isValidHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

func randomNonZeroHex(nBytes int) string {
	buf := make([]byte, nBytes)
	for {
		_, _ = rand.Read(buf)
		allZero := true
		for _, b := range buf {
			if b != 0 {
				allZero = false
				break
			}
		}
		if !allZero {
			return hex.EncodeToString(buf)
		}
	}
}
