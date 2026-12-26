// Package adapter runs a provider adapter against the Signalbox worker API.
//
// An adapter implements Adapter and any of the capability interfaces below. The
// Runner owns the protocol: sessions, leases, decision checks, credentials, the
// submission record and the mapping from errors to outcomes.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/coolguy1771/signalbox/api/admin"
	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-sdk/credential"
)

// Manifest states what an adapter can do. An operator approves it in core.
type Manifest = admin.Manifest

// Adapter is the minimum an implementation provides.
type Adapter interface {
	Manifest() Manifest
}

// Call carries what one provider request needs.
type Call struct {
	InstanceID string
	BaseURL    *url.URL
	HTTP       *http.Client // Can reach BaseURL's origin only.
	Credential credential.Secret
}

// Native identifies an object at the provider.
type Native struct {
	ID       string // Stable key, including parent keys where needed.
	URL      string // Optional https link on the instance's host.
	Revision string // Optional full commit SHA that the provider reports.
}

// PipelineRunCreator starts a run. It must put task.CorrelationId where
// PipelineRunFinder can find it, and must not retry after an unclear response.
type PipelineRunCreator interface {
	CreatePipelineRun(ctx context.Context, call Call, task worker.CreateRunTask) (Native, error)
}

// PipelineRunFinder looks for a run that an earlier attempt may have started. It
// must not write. It returns ErrProvenAbsent only when it has searched everywhere
// the run could be; if it is unsure it returns any other error.
type PipelineRunFinder interface {
	FindPipelineRun(ctx context.Context, call Call, task worker.CreateRunTask) (Native, error)
}

// PipelineRunCanceller stops a run. Stopping a finished run is not an error.
type PipelineRunCanceller interface {
	CancelPipelineRun(ctx context.Context, call Call, task worker.CancelRunTask) error
}

// RefResolver resolves a branch or tag to a full commit SHA.
type RefResolver interface {
	ResolveRef(ctx context.Context, call Call, task worker.ResolveRefTask) (sha string, err error)
}

// ErrProvenAbsent means that the provider definitely did not act.
var ErrProvenAbsent = errors.New("the provider has no such execution")

// Code is a typed provider outcome. It never carries an upstream message.
type Code = worker.TaskResultCreateErrorCode

// Refused means that the provider definitely did not act on the request. Return
// any other error when that is not certain, such as after a timeout or a 5xx.
type Refused struct {
	Code       Code
	RetryAfter time.Duration // Optional. Only for throttling.
	Err        error         // Optional cause, for local logs only.
}

// Error implements error.
func (e *Refused) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	}
	return string(e.Code)
}

// Unwrap returns the cause.
func (e *Refused) Unwrap() error { return e.Err }

// CheckResponse turns an unsuccessful HTTP response into an error. A 4xx response
// is a refusal. Anything else leaves the outcome open.
func CheckResponse(res *Response) error {
	cause := fmt.Errorf("provider answered %d", res.StatusCode)
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode == http.StatusUnauthorized:
		return &Refused{Code: worker.TaskResultCreateErrorCodeCREDENTIALREJECTED, Err: cause}
	case res.StatusCode == http.StatusForbidden && res.Header.Get("Retry-After") == "":
		return &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERDENIED, Err: cause}
	case res.StatusCode == http.StatusNotFound:
		return &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERNOTFOUND, Err: cause}
	case res.StatusCode == http.StatusTooManyRequests, res.StatusCode == http.StatusForbidden:
		return &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERTHROTTLED, RetryAfter: retryAfter(res), Err: cause}
	case res.StatusCode == http.StatusRequestTimeout:
		return cause
	case res.StatusCode >= 400 && res.StatusCode < 500:
		return &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERINVALIDINPUT, Err: cause}
	default:
		return cause
	}
}

func retryAfter(res *Response) time.Duration {
	const fallback, limit = time.Minute, time.Hour
	d, err := time.ParseDuration(res.Header.Get("Retry-After") + "s")
	if err != nil || d <= 0 {
		return fallback
	}
	return min(d, limit)
}
