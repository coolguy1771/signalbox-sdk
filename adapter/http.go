package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-sdk/egress"
)

const (
	maxResponse    = 8 << 20
	notSentBackoff = 30 * time.Second
)

// Response is a provider response that was read completely.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Do sends a request and reads the response, up to a limit.
func (c Call) Do(req *http.Request) (*Response, error) {
	res, err := c.HTTP.Do(req) //nolint:gosec // The egress client reaches the registered provider only.
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := egress.ReadLimited(res.Body, maxResponse)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return &Response{StatusCode: res.StatusCode, Header: res.Header, Body: body}, nil
}

// GetJSON reads a JSON document. authorize adds the credential, and check turns an
// unsuccessful response into an error; CheckResponse is the usual choice.
func (c Call) GetJSON(ctx context.Context, u *url.URL, authorize func(*http.Request), check func(*Response) error, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	authorize(req)
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	if err := check(res); err != nil {
		return err
	}
	if err := json.Unmarshal(res.Body, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// NotSent marks an error from a check that ran before the write. The write was
// never sent, so its outcome is certain even if the check itself was unclear.
func NotSent(err error) error {
	var refused *Refused
	if err == nil || errors.As(err, &refused) {
		return err
	}
	return &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERUNAVAILABLE, RetryAfter: notSentBackoff, Err: err}
}
