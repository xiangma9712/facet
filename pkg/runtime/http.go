package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
)

type requestIDKey struct{}

// ContextWithRequestID attaches a request correlation ID to ctx.
func ContextWithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext retrieves the request correlation ID from ctx.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// EnsureRequestID reuses X-Request-Id from the incoming HTTP request or generates a fresh one,
// attaches it to ctx, and echoes it on the HTTP response header.
func EnsureRequestID(w http.ResponseWriter, r *http.Request) (context.Context, string) {
	id := r.Header.Get("X-Request-Id")
	if id == "" {
		buf := make([]byte, 8)
		_, _ = rand.Read(buf)
		id = "req_" + hex.EncodeToString(buf)
	}
	w.Header().Set("X-Request-Id", id)
	return ContextWithRequestID(r.Context(), id), id
}

// ExchangeRequestContext runs the Surface's AuthAdapter and TokenExchanger and returns a context
// populated with both the verified Principal and the signed internal token for downstream Core gRPC calls.
func ExchangeRequestContext(ctx context.Context, r *http.Request, adapter auth.AuthAdapter, exchanger auth.TokenExchanger, opts auth.ExchangeOptions) (context.Context, *auth.Principal, error) {
	id, err := adapter.Authenticate(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	token, principal, err := exchanger.Exchange(id, opts)
	if err != nil {
		return nil, nil, err
	}
	ctx = auth.ContextWithPrincipal(ctx, principal)
	ctx = auth.ContextWithRawToken(ctx, token)
	return ctx, principal, nil
}

// ExchangeOptionalRequestContext attempts edge authentication for operations with auth: optional.
// When no credentials are present (ErrNoCredentials), it succeeds with a nil Principal.
// Invalid or expired credentials still fail with an error.
func ExchangeOptionalRequestContext(ctx context.Context, r *http.Request, adapter auth.AuthAdapter, exchanger auth.TokenExchanger, opts auth.ExchangeOptions) (context.Context, *auth.Principal, error) {
	if adapter == nil {
		return ctx, nil, nil
	}
	id, err := adapter.Authenticate(ctx, r)
	if err != nil {
		if errors.Is(err, auth.ErrNoCredentials) {
			return ctx, nil, nil
		}
		return nil, nil, err
	}
	token, principal, err := exchanger.Exchange(id, opts)
	if err != nil {
		return nil, nil, err
	}
	ctx = auth.ContextWithPrincipal(ctx, principal)
	ctx = auth.ContextWithRawToken(ctx, token)
	return ctx, principal, nil
}

// WriteAuthError writes an HTTP authentication failure, emitting WWW-Authenticate
// when err is or wraps an *auth.ChallengeError (e.g. MCP OAuth 2.1 / RFC 9728).
func WriteAuthError(w http.ResponseWriter, err error) {
	var ce *auth.ChallengeError
	if errors.As(err, &ce) {
		if ce.WWWAuthenticate != "" {
			w.Header().Set("WWW-Authenticate", ce.WWWAuthenticate)
		}
		WriteJSON(w, ce.HTTPStatus(), map[string]any{
			"error": map[string]any{
				"code":    "unauthenticated",
				"message": ce.Error(),
			},
		})
		return
	}
	WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"error": map[string]any{
			"code":    "unauthenticated",
			"message": "authentication failed",
		},
	})
}

// WriteJSON writes a JSON response with status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError maps Connect/gRPC errors to sanitized HTTP JSON error responses.
// Internal errors (CodeInternal / unknown errors) never leak raw implementation details
// to external clients; instead they return a safe message paired with request_id.
func WriteError(w http.ResponseWriter, ctx context.Context, err error) {
	status := http.StatusInternalServerError
	code := "internal"
	publicMsg := "internal server error"

	var ce *connect.Error
	if errors.As(err, &ce) {
		code = ce.Code().String()
		switch ce.Code() {
		case connect.CodeInvalidArgument:
			status = http.StatusBadRequest
			publicMsg = ce.Message()
		case connect.CodeUnauthenticated:
			status = http.StatusUnauthorized
			publicMsg = "authentication required"
		case connect.CodePermissionDenied:
			status = http.StatusForbidden
			publicMsg = ce.Message()
		case connect.CodeNotFound:
			status = http.StatusNotFound
			publicMsg = ce.Message()
		case connect.CodeDeadlineExceeded:
			status = http.StatusGatewayTimeout
			publicMsg = "upstream request timed out"
		default:
			status = http.StatusInternalServerError
			publicMsg = "internal server error"
		}
	}

	payload := map[string]any{
		"code":    code,
		"message": publicMsg,
	}
	if reqID := RequestIDFromContext(ctx); reqID != "" {
		payload["request_id"] = reqID
	}
	WriteJSON(w, status, map[string]any{"error": payload})
}

// QueryInt64 parses an integer query parameter (returns 0 if empty or invalid).
func QueryInt64(r *http.Request, name string) int64 {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// QueryBool parses a boolean query parameter.
func QueryBool(r *http.Request, name string) bool {
	v := r.URL.Query().Get(name)
	if v == "" {
		return false
	}
	b, _ := strconv.ParseBool(v)
	return b
}

// QueryFloat64 parses a floating-point query parameter.
func QueryFloat64(r *http.Request, name string) float64 {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0
	}
	f, _ := strconv.ParseFloat(v, 64)
	return f
}
