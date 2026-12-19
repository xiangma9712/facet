package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	"github.com/xiangma9712/facet/pkg/auth"
)

// ExchangeRequestContext runs the Surface's AuthAdapter and TokenExchanger and returns a context
// populated with both the verified Principal and the signed internal token for downstream Core RPCs.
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

// WriteJSON writes a JSON response with status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError maps Connect/domain errors to clean HTTP JSON error responses.
func WriteError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal"
	var ce *connect.Error
	if errors.As(err, &ce) {
		code = ce.Code().String()
		switch ce.Code() {
		case connect.CodeInvalidArgument:
			status = http.StatusBadRequest
		case connect.CodeUnauthenticated:
			status = http.StatusUnauthorized
		case connect.CodePermissionDenied:
			status = http.StatusForbidden
		case connect.CodeNotFound:
			status = http.StatusNotFound
		case connect.CodeDeadlineExceeded:
			status = http.StatusGatewayTimeout
		}
	}
	WriteJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": err.Error(),
		},
	})
}
