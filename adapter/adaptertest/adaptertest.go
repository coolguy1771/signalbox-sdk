// Package adaptertest holds conformance checks that every adapter should pass.
package adaptertest

import (
	"regexp"
	"testing"

	"github.com/Masterminds/semver/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/admin"

	"github.com/coolguy1771/signalbox-sdk/adapter"
)

var permission = regexp.MustCompile(`^[a-z]+(\.[a-z][a-z-]*)+$`)

// CheckManifest verifies that a manifest is well formed and claims exactly what
// the adapter implements.
func CheckManifest(t *testing.T, a adapter.Adapter) {
	t.Helper()
	m := a.Manifest()
	assert.NotEmpty(t, m.ImplementationId)
	assert.NotEmpty(t, m.NativeScopeKind)
	assert.NotEmpty(t, m.DiscoveryModes)
	_, err := semver.StrictNewVersion(m.Version)
	require.NoError(t, err, "version must be a semantic version")
	require.NotEmpty(t, m.Contracts)
	for _, c := range m.Contracts {
		_, err := semver.NewConstraint(c.Range)
		require.NoError(t, err, "contract range for %s", c.Domain)
	}

	claimed := map[string]bool{}
	for _, c := range m.Capabilities {
		assert.Regexp(t, permission, c.Id)
		assert.False(t, claimed[c.Id], "%s is listed twice", c.Id)
		claimed[c.Id] = true
		assert.NotEmpty(t, c.IdentityModes, "%s has no identity mode", c.Id)
		assert.NotEmpty(t, c.RequiredProviderPermissions, "%s must declare the provider permissions it needs", c.Id)

		if c.Id == "ci.pipeline-runs.create" {
			require.NotNil(t, c.WriteGuarantee, "%s needs a write guarantee", c.Id)
			require.NotNil(t, c.RevisionGuarantee, "%s needs a revision guarantee", c.Id)
			_, finds := a.(adapter.PipelineRunFinder)
			assert.Equal(t, *c.WriteGuarantee == admin.ManifestCapabilitiesWriteGuaranteeCORRELATIONLOOKUP, finds,
				"CORRELATION_LOOKUP must be claimed exactly when PipelineRunFinder is implemented")
			_, cancels := a.(adapter.PipelineRunCanceller)
			assert.Equal(t, cancels, c.CancelSupported != nil && *c.CancelSupported, "cancel_supported")
		}
	}

	_, creates := a.(adapter.PipelineRunCreator)
	_, cancels := a.(adapter.PipelineRunCanceller)
	_, resolves := a.(adapter.RefResolver)
	for id, implemented := range map[string]bool{
		"ci.pipeline-runs.create": creates,
		"ci.pipeline-runs.cancel": cancels,
		"scm.commits.read-detail": resolves,
	} {
		assert.Equal(t, implemented, claimed[id], "%s: claimed and implemented must agree", id)
	}
}
