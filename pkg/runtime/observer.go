package runtime

import (
	"context"
	"time"
)

// StepEvent describes the execution outcome of a single compiled BFF DAG step.
// Hook a StepObserver into a generated BFF to emit Prometheus metrics, structured logs,
// or degradation alerts without cluttering Surface Specs.
type StepEvent struct {
	Surface   string
	Operation string
	StepID    string
	Kind      string // "rpc" or "capabilities"
	Target    string // e.g. "examples.commerce.v1.ShippingService/GetShippingStatus"
	Optional  bool
	Degraded  bool // true when an optional step failed and fell back gracefully
	Duration  time.Duration
	Err       error
}

// StepObserver receives telemetry events for each step executed inside a generated BFF.
type StepObserver interface {
	ObserveStep(ctx context.Context, evt StepEvent)
}

// StepObserverFunc adapts a plain function to StepObserver.
type StepObserverFunc func(ctx context.Context, evt StepEvent)

func (f StepObserverFunc) ObserveStep(ctx context.Context, evt StepEvent) {
	f(ctx, evt)
}
