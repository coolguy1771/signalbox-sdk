package credential

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretNeverPrints(t *testing.T) {
	t.Parallel()
	s := NewSecret("ana", "hunter2")
	encoded, err := json.Marshal(s)
	require.NoError(t, err)
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), s.LogValue().String(), string(encoded)} {
		assert.NotContains(t, out, "hunter2")
	}
}

func TestFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "east", "USER_ENROLLED_TOKEN"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "east", "SERVICE"), []byte("robot:abc\n"), 0o600))
	src := Files{Dir: dir}

	s, err := src.Credential(t.Context(), Request{InstanceID: "east", IdentityMode: "SERVICE"})
	require.NoError(t, err)
	assert.Equal(t, "robot", s.Username)
	assert.Equal(t, "abc", s.Reveal())

	// A missing user credential must not fall back to the service account.
	_, err = src.Credential(t.Context(), Request{InstanceID: "east", IdentityMode: "USER_ENROLLED_TOKEN", GrantID: "g1"})
	require.ErrorIs(t, err, ErrRejected)

	_, err = src.Credential(t.Context(), Request{InstanceID: "../east", IdentityMode: "SERVICE"})
	require.ErrorIs(t, err, ErrRejected)
}
