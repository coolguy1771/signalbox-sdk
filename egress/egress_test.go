package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientIsPinnedToOneOrigin(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	require.NoError(t, err)
	client, err := NewClient(base, AllowLoopback())
	require.NoError(t, err)

	get := func(target string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		require.NoError(t, err)
		return client.Do(req)
	}

	res, err := get(srv.URL + "/redirect")
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusFound, res.StatusCode, "redirects are returned, not followed")

	_, err = get("http://localhost:1/") //nolint:bodyclose // There is no response.
	require.ErrorIs(t, err, ErrDestination)
}

func TestAddressRules(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"169.254.169.254:80", "[fe80::1]:443", "127.0.0.1:443", "[::ffff:127.0.0.1]:443", "0.0.0.0:443", "[ff02::1]:443"} {
		require.ErrorIs(t, checkAddress(a, false), ErrAddress, a)
	}
	for _, a := range []string{"10.0.0.8:443", "140.82.112.3:443"} {
		require.NoError(t, checkAddress(a, false), a)
	}
}

func TestRejectsUnsafeBaseURLs(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"http://jenkins.example", "https://user:pw@jenkins.example", "https://jenkins.example?x=1", "file:///etc/passwd"} {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		_, err = NewClient(u)
		require.Error(t, err, raw)
		assert.NotContains(t, err.Error(), "pw")
	}
}

func TestReadLimited(t *testing.T) {
	t.Parallel()
	_, err := ReadLimited(strings.NewReader("12345"), 4)
	require.ErrorIs(t, err, ErrTooLarge)
	b, err := ReadLimited(strings.NewReader("1234"), 4)
	require.NoError(t, err)
	assert.Equal(t, "1234", string(b))
}
