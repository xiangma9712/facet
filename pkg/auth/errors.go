package auth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

var (
	// ErrNoCredentials indicates an AuthAdapter did not find credentials for its scheme
	// (e.g. no X-API-Key header), signaling ChainAdapters to try the next adapter.
	ErrNoCredentials = errors.New("no credentials present for adapter")

	// ErrUnauthenticated indicates authentication failed because no valid credentials were provided.
	ErrUnauthenticated = errors.New("unauthenticated")
)

// ChallengeError carries HTTP authentication challenge metadata (such as WWW-Authenticate
// for MCP OAuth 2.1 / RFC 9728 or External OAuth Bearer APIs).
type ChallengeError struct {
	StatusCode      int
	WWWAuthenticate string
	Message         string
	Err             error
}

func (e *ChallengeError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "authentication required"
}

func (e *ChallengeError) Unwrap() error {
	return e.Err
}

// HTTPStatus returns StatusCode or defaults to 401 Unauthorized.
func (e *ChallengeError) HTTPStatus() int {
	if e.StatusCode != 0 {
		return e.StatusCode
	}
	return http.StatusUnauthorized
}

// NewMCPBearerChallenge constructs an RFC 9728-compliant Bearer WWW-Authenticate challenge
// so MCP clients (Claude, Cursor, etc.) can automatically discover OAuth 2.1 metadata.
func NewMCPBearerChallenge(resourceMetadataURL, errCode, description string) *ChallengeError {
	var parts []string
	if resourceMetadataURL != "" {
		parts = append(parts, fmt.Sprintf(`resource_metadata=%q`, resourceMetadataURL))
	}
	if errCode != "" {
		parts = append(parts, fmt.Sprintf(`error=%q`, errCode))
	}
	if description != "" {
		parts = append(parts, fmt.Sprintf(`error_description=%q`, description))
	}
	hdr := "Bearer"
	if len(parts) > 0 {
		hdr += " " + strings.Join(parts, ", ")
	}
	msg := description
	if msg == "" {
		msg = "authentication required"
	}
	wrapped := ErrUnauthenticated
	if errCode == "" {
		wrapped = ErrNoCredentials
	}
	return &ChallengeError{
		StatusCode:      http.StatusUnauthorized,
		WWWAuthenticate: hdr,
		Message:         msg,
		Err:             wrapped,
	}
}
