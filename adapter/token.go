package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// fileToken reads the workload token for each request, because the platform that
// issues it, such as Kubernetes, replaces the file before the token expires.
type fileToken struct{ path string }

func (t fileToken) authorize(_ context.Context, req *http.Request) error {
	b, err := os.ReadFile(t.path)
	if err != nil {
		return fmt.Errorf("read workload token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return errors.New("workload token file is empty")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}
