package diag

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPprofRefusesNetworkAddresses(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{":6060", "0.0.0.0:6060", "10.0.0.1:6060", "[::]:6060"} {
		require.Error(t, Run(t.Context(), Config{PprofAddr: addr}, nil), addr)
	}
	for _, addr := range []string{"127.0.0.1:6060", "[::1]:6060", "localhost:6060"} {
		require.NoError(t, requireLoopback(addr), addr)
	}
}

func TestReadinessFollowsDependencies(t *testing.T) {
	t.Parallel()
	mux := healthMux(func(context.Context) error { return errors.New("database password is hunter2") })
	for path, want := range map[string]int{"/livez": http.StatusNoContent, "/readyz": http.StatusServiceUnavailable} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		assert.Equal(t, want, rec.Code, path)
		assert.Empty(t, rec.Body.String(), "health responses must not carry detail")
	}
}
