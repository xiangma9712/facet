package tracectx_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/xiangma9712/facet/pkg/tracectx"
)

func TestParseAndPropagateW3CTraceContext(t *testing.T) {
	const incomingTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	const incomingTS = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"

	hdr := http.Header{}
	hdr.Set(tracectx.TraceparentHeader, incomingTP)
	hdr.Set(tracectx.TracestateHeader, incomingTS)

	ctx, bffSpan := tracectx.ExtractHeaders(context.Background(), hdr)
	if bffSpan.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("unexpected trace_id: %s", bffSpan.TraceID)
	}
	if bffSpan.ParentSpanID != "00f067aa0ba902b7" {
		t.Fatalf("unexpected parent_span_id: %s", bffSpan.ParentSpanID)
	}
	if bffSpan.SpanID == bffSpan.ParentSpanID || !bffSpan.Valid() {
		t.Fatalf("expected distinct valid child span_id, got %+v", bffSpan)
	}
	if bffSpan.TraceState != incomingTS {
		t.Fatalf("expected tracestate preserved, got %q", bffSpan.TraceState)
	}

	// Starting two child spans (e.g. parallel DAG RPC calls) yields distinct span_ids sharing TraceID and ParentSpanID.
	ctxA, spanA := tracectx.StartSpan(ctx)
	_, spanB := tracectx.StartSpan(ctx)
	if spanA.TraceID != bffSpan.TraceID || spanB.TraceID != bffSpan.TraceID {
		t.Fatal("child spans must preserve trace_id")
	}
	if spanA.ParentSpanID != bffSpan.SpanID || spanB.ParentSpanID != bffSpan.SpanID {
		t.Fatal("child spans must link to bffSpan as parent_span_id")
	}
	if spanA.SpanID == spanB.SpanID {
		t.Fatal("sibling spans must have distinct span_ids")
	}

	outHdr := http.Header{}
	tracectx.InjectHeaders(ctxA, outHdr)
	parsed, ok := tracectx.ParseTraceparent(outHdr.Get(tracectx.TraceparentHeader))
	if !ok || parsed.TraceID != spanA.TraceID || parsed.SpanID != spanA.SpanID {
		t.Fatalf("injected traceparent failed round-trip: %q", outHdr.Get(tracectx.TraceparentHeader))
	}
	if outHdr.Get(tracectx.TracestateHeader) != incomingTS {
		t.Fatalf("expected tracestate injected, got %q", outHdr.Get(tracectx.TracestateHeader))
	}
}

func TestInvalidTraceparentStartsFreshRoot(t *testing.T) {
	for _, bad := range []string{
		"",
		"not-a-traceparent",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01", // all-zero trace_id
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", // all-zero span_id
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", // invalid version ff
	} {
		if _, ok := tracectx.ParseTraceparent(bad); ok {
			t.Fatalf("expected %q to fail ParseTraceparent", bad)
		}
	}

	_, sc := tracectx.ExtractHeaders(context.Background(), http.Header{})
	if !sc.Valid() || sc.ParentSpanID != "" {
		t.Fatalf("expected valid root span, got %+v", sc)
	}
}
