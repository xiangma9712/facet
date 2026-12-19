package authz

import (
	"context"
	"sync/atomic"
)

type witnessKey struct{}

type witness struct {
	checked atomic.Bool
}

// WithWitness attaches a mutable authorization witness to ctx.
// Core interceptors inspect this witness after the handler returns to guarantee
// that handlers with RESOURCE_CHECK_REQUIRED never forget resource-level authz.
func WithWitness(ctx context.Context) context.Context {
	return context.WithValue(ctx, witnessKey{}, &witness{})
}

// MarkChecked records that a resource-level authorization check was executed for ctx.
func MarkChecked(ctx context.Context) {
	if w, ok := ctx.Value(witnessKey{}).(*witness); ok && w != nil {
		w.checked.Store(true)
	}
}

// WasChecked reports whether MarkChecked was called on ctx.
func WasChecked(ctx context.Context) bool {
	if w, ok := ctx.Value(witnessKey{}).(*witness); ok && w != nil {
		return w.checked.Load()
	}
	return false
}
