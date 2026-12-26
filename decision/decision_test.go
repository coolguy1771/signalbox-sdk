package decision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/worker"
)

type staticKey struct{ key jose.JSONWebKey }

func (s staticKey) Key(context.Context, string) (*jose.JSONWebKey, error) { return &s.key, nil }

func fixture(t *testing.T) (worker.TaskLease, worker.DecisionClaims) {
	t.Helper()
	lease := worker.TaskLease{TaskId: "task_1", InstanceId: "east", Generation: 4}
	require.NoError(t, lease.Payload.FromCreateRunTask(worker.CreateRunTask{
		Kind: worker.CreateRunTaskKindCREATEPIPELINERUN, CorrelationId: "corr_1", NativePipelineId: "payments/billing",
		Revision: "80a95b41e939fdfe914dc62aa76f58d01c4d6751", RevisionPolicy: worker.CreateRunTaskRevisionPolicyVERIFY,
		Inputs: map[string]any{"b": 1, "a": "<x>"},
	}))
	raw, err := lease.Payload.MarshalJSON()
	require.NoError(t, err)
	digest, err := PayloadDigest(raw)
	require.NoError(t, err)
	return lease, worker.DecisionClaims{
		Iss: "core", Aud: "zone-a", Exp: int(time.Now().Add(time.Minute).Unix()), Jti: "j",
		TenantId: "ten", PrincipalId: "ana", TaskId: "task_1", Generation: 4, Capability: "ci.pipeline-runs.create",
		InstanceId: "east", NativeTarget: "payments/billing", InputDigest: digest,
		IdentityMode: worker.DecisionClaimsIdentityModeSERVICE, PolicyRevision: "1",
	}
}

func sign(t *testing.T, alg jose.SignatureAlgorithm, key any, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, nil)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	sig, err := signer.Sign(payload)
	require.NoError(t, err)
	out, err := sig.CompactSerialize()
	require.NoError(t, err)
	return out
}

func TestVerify(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := &Verifier{Keys: staticKey{jose.JSONWebKey{Key: key.Public(), Use: "sig"}}, Issuer: "core", Zone: "zone-a"}

	lease, claims := fixture(t)
	lease.Decision = sign(t, jose.ES256, key, claims)
	got, err := v.Verify(t.Context(), &lease)
	require.NoError(t, err)
	assert.Equal(t, "ana", got.PrincipalId)

	for name, change := range map[string]func(*worker.DecisionClaims){
		"issuer":     func(c *worker.DecisionClaims) { c.Iss = "elsewhere" },
		"zone":       func(c *worker.DecisionClaims) { c.Aud = "zone-b" },
		"expiry":     func(c *worker.DecisionClaims) { c.Exp = int(time.Now().Add(-time.Second).Unix()) },
		"task":       func(c *worker.DecisionClaims) { c.TaskId = "task_2" },
		"generation": func(c *worker.DecisionClaims) { c.Generation = 3 },
		"instance":   func(c *worker.DecisionClaims) { c.InstanceId = "west" },
		"capability": func(c *worker.DecisionClaims) { c.Capability = "ci.pipelines.create" },
		"target":     func(c *worker.DecisionClaims) { c.NativeTarget = "payments/other" },
		"inputs":     func(c *worker.DecisionClaims) { c.InputDigest = "sha256:00" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lease, claims := fixture(t)
			change(&claims)
			lease.Decision = sign(t, jose.ES256, key, claims)
			_, err := v.Verify(t.Context(), &lease)
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
	t.Run("wrong key", func(t *testing.T) {
		t.Parallel()
		lease, claims := fixture(t)
		lease.Decision = sign(t, jose.ES256, other, claims)
		_, err := v.Verify(t.Context(), &lease)
		require.ErrorIs(t, err, ErrInvalid)
	})
	t.Run("token cannot choose the algorithm", func(t *testing.T) {
		t.Parallel()
		lease, claims := fixture(t)
		lease.Decision = sign(t, jose.HS256, []byte("0123456789abcdef0123456789abcdef"), claims)
		_, err := v.Verify(t.Context(), &lease)
		require.ErrorIs(t, err, ErrInvalid)
	})
}

func TestPayloadDigestIgnoresFormatting(t *testing.T) {
	t.Parallel()
	a, err := PayloadDigest([]byte(`{"a":1,"b":{"d":10000000000000001,"c":"<"}}`))
	require.NoError(t, err)
	b, err := PayloadDigest([]byte("{ \"b\": {\"c\":\"<\", \"d\":10000000000000001},\n\"a\":1}"))
	require.NoError(t, err)
	assert.Equal(t, a, b)
	c, err := PayloadDigest([]byte(`{"a":1,"b":{"d":10000000000000002,"c":"<"}}`))
	require.NoError(t, err)
	assert.NotEqual(t, a, c, "large numbers must not be rounded together")
}
