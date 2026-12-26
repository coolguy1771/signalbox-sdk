package decision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/coolguy1771/signalbox-sdk/egress"
)

const (
	maxKeySetBytes = 64 << 10
	refetchAfter   = 30 * time.Second
)

// RemoteKeys reads a JWK set and fetches it again when it meets an unknown key
// ID, which is how a key rotation appears.
type RemoteKeys struct {
	url    string
	client *http.Client

	mu      sync.Mutex
	set     jose.JSONWebKeySet
	fetched time.Time
}

// NewRemoteKeys returns a key source for url.
func NewRemoteKeys(url string, client *http.Client) *RemoteKeys {
	return &RemoteKeys{url: url, client: client}
}

// Key implements Keys. Fetches are limited, so forged key IDs cannot cause a
// stream of requests.
func (k *RemoteKeys) Key(ctx context.Context, id string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key := find(k.set, id); key != nil {
		return key, nil
	}
	if time.Since(k.fetched) < refetchAfter {
		return nil, fmt.Errorf("%w: unknown key", ErrInvalid)
	}
	set, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.set, k.fetched = set, time.Now()
	if key := find(set, id); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("%w: unknown key", ErrInvalid)
}

func find(set jose.JSONWebKeySet, id string) *jose.JSONWebKey {
	for _, key := range set.Key(id) {
		if key.Valid() && key.IsPublic() && key.Use == "sig" {
			return &key
		}
	}
	return nil
}

func (k *RemoteKeys) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return set, err
	}
	res, err := k.client.Do(req)
	if err != nil {
		return set, fmt.Errorf("fetch decision keys: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return set, fmt.Errorf("fetch decision keys: status %d", res.StatusCode)
	}
	body, err := egress.ReadLimited(res.Body, maxKeySetBytes)
	if err != nil {
		return set, fmt.Errorf("fetch decision keys: %w", err)
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return set, fmt.Errorf("fetch decision keys: %w", err)
	}
	return set, nil
}
