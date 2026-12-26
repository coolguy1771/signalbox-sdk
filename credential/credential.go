// Package credential hands short-lived provider credentials to an adapter.
//
// The production source is the vault in the worker boundary, which checks the
// lease with core before it releases anything. No vault product is selected yet
// (docs/design.md, open decision 3), so only a file source exists here.
package credential

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrRejected means that the credential is missing, revoked or needs the user to
// connect their account again. Retrying does not help.
var ErrRejected = errors.New("credential is not usable")

// Request identifies the lease that needs a credential.
type Request struct {
	LeaseID, TaskID, InstanceID string
	Generation                  int32
	IdentityMode                string
	GrantID                     string // Empty for SERVICE and AUTOMATION.
}

// Source releases a credential for one lease. An implementation must never
// substitute another identity mode for the one requested.
type Source interface {
	Credential(context.Context, Request) (Secret, error)
}

// Secret is a provider credential that does not print itself.
type Secret struct {
	Username string // Set for providers that use basic authentication.
	value    string
}

// NewSecret wraps a value.
func NewSecret(username, value string) Secret { return Secret{Username: username, value: value} }

// Reveal returns the raw value. Call it only where a request header is set.
func (s Secret) Reveal() string { return s.value }

// String implements fmt.Stringer.
func (Secret) String() string { return "[REDACTED]" }

// GoString implements fmt.GoStringer.
func (Secret) GoString() string { return "[REDACTED]" }

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalText keeps a secret out of JSON and other encodings.
func (Secret) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// Files reads secrets from a directory, such as a mounted Kubernetes secret. The
// file for a user mode is <instance>/<mode>/<grant>, and otherwise
// <instance>/<mode>. Its content is "username:token" or just a token.
//
// Files does not verify the lease. Use it for development and SERVICE mode only.
type Files struct{ Dir string }

var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Credential implements Source.
func (f Files) Credential(_ context.Context, r Request) (Secret, error) {
	parts := []string{r.InstanceID, r.IdentityMode}
	if strings.HasPrefix(r.IdentityMode, "USER_") {
		parts = append(parts, r.GrantID)
	}
	for _, p := range parts {
		if !safeName.MatchString(p) {
			return Secret{}, fmt.Errorf("%w: invalid reference", ErrRejected)
		}
	}
	root, err := os.OpenRoot(f.Dir)
	if err != nil {
		return Secret{}, fmt.Errorf("open credential directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	b, err := root.ReadFile(filepath.Join(parts...))
	if errors.Is(err, os.ErrNotExist) {
		return Secret{}, ErrRejected
	}
	if err != nil {
		return Secret{}, fmt.Errorf("read credential: %w", err)
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return Secret{}, ErrRejected
	}
	if user, token, ok := strings.Cut(text, ":"); ok {
		return NewSecret(user, token), nil
	}
	return NewSecret("", text), nil
}
