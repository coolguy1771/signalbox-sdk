// Package decision verifies the signed decision in each task lease.
//
// Core signs what it allowed. A worker checks that signature, and that the lease
// it received is the one that was allowed, before it asks for a credential. This
// package cannot sign: a worker must not be able to create its own authority.
package decision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/coolguy1771/signalbox/api/worker"
)

// Algorithm is the only accepted signature algorithm. It is fixed here so that a
// token header can never choose it.
const Algorithm = jose.ES256

// ErrInvalid is wrapped by every verification failure.
var ErrInvalid = errors.New("decision is invalid")

// Keys finds a public key by ID.
type Keys interface {
	Key(ctx context.Context, id string) (*jose.JSONWebKey, error)
}

// Verifier checks decisions addressed to one worker zone.
type Verifier struct {
	Keys   Keys
	Issuer string
	Zone   string
	Now    func() time.Time // Defaults to time.Now.
}

// Verify returns the claims if the decision is authentic, current and describes
// exactly this lease.
func (v *Verifier) Verify(ctx context.Context, lease *worker.TaskLease) (*worker.DecisionClaims, error) {
	sig, err := jose.ParseSignedCompact(lease.Decision, []jose.SignatureAlgorithm{Algorithm})
	if err != nil {
		return nil, fmt.Errorf("%w: parse: %w", ErrInvalid, err)
	}
	key, err := v.Keys.Key(ctx, sig.Signatures[0].Protected.KeyID)
	if err != nil {
		return nil, fmt.Errorf("find decision key: %w", err)
	}
	payload, err := sig.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}
	var c worker.DecisionClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: claims: %w", ErrInvalid, err)
	}

	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	raw, err := lease.Payload.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrInvalid, err)
	}
	digest, err := PayloadDigest(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrInvalid, err)
	}
	capability, target, err := Describe(lease.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrInvalid, err)
	}
	for _, check := range []struct {
		name string
		ok   bool
	}{
		{"iss", c.Iss == v.Issuer},
		{"aud", c.Aud == v.Zone},
		{"exp", now().Before(time.Unix(int64(c.Exp), 0))},
		{"task_id", c.TaskId == lease.TaskId},
		{"generation", c.Generation == lease.Generation},
		{"instance_id", c.InstanceId == lease.InstanceId},
		{"capability", c.Capability == capability},
		{"native_target", c.NativeTarget == target},
		{"input_digest", c.InputDigest == digest},
	} {
		if !check.ok {
			return nil, fmt.Errorf("%w: %s does not match", ErrInvalid, check.name)
		}
	}
	return &c, nil
}

// Describe returns the capability that a payload needs and the native object it
// acts on. Core signs these values and workers compare them.
func Describe(p worker.TaskPayload) (capability, target string, err error) {
	v, err := p.ValueByDiscriminator()
	if err != nil {
		return "", "", err
	}
	switch t := v.(type) {
	case worker.CreatePipelineTask:
		return "ci.pipelines.create", t.NativeScope, nil
	case worker.CreateRunTask:
		return "ci.pipeline-runs.create", t.NativePipelineId, nil
	case worker.CancelRunTask:
		return "ci.pipeline-runs.cancel", t.NativeRunId, nil
	case worker.ResolveRefTask:
		return "scm.commits.read-detail", t.NativeRepositoryId, nil
	case worker.ReadLogTask:
		return "ci.logs.read", t.NativeRunId, nil
	default:
		return "", "", fmt.Errorf("no capability is defined for %T", v)
	}
}

// PayloadDigest hashes a task payload independently of key order and whitespace.
func PayloadDigest(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // Keep numbers exactly as they were sent.
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical) // Sorts map keys.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimRight(canonical.Bytes(), "\n"))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
