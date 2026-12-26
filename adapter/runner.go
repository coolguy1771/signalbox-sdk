package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/errgroup"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-sdk/credential"
	"github.com/coolguy1771/signalbox-sdk/decision"
	"github.com/coolguy1771/signalbox-sdk/egress"
)

const scope = "github.com/coolguy1771/signalbox-sdk/adapter"

var (
	tracer = otel.Tracer(scope)
	meter  = otel.Meter(scope)
)

// errSession means that a new session is needed.
var errSession = errors.New("worker session is no longer valid")

// Runner leases tasks from core and runs them with an adapter.
type Runner struct {
	cfg         Config
	adapter     Adapter
	api         *worker.ClientWithResponses
	credentials credential.Source
	instances   map[string]Call
	core        *url.URL
	coreHTTP    *http.Client
	tasks       metric.Float64Histogram
	ready       atomic.Bool
}

// NewRunner builds a runner. It opens no connection.
func NewRunner(cfg Config, a Adapter, credentials credential.Source, instances []InstanceConfig) (*Runner, error) {
	if len(a.Manifest().Contracts) == 0 {
		return nil, errors.New("the adapter's manifest declares no contracts")
	}
	core, err := url.Parse(cfg.CoreURL)
	if err != nil {
		return nil, fmt.Errorf("core URL: %w", err)
	}
	r := &Runner{
		cfg: cfg, adapter: a, credentials: credentials, core: core,
		instances: make(map[string]Call, len(instances)),
		coreHTTP:  &http.Client{Timeout: 45 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)},
	}

	var opts []egress.Option
	if cfg.AllowInsecure {
		opts = append(opts, egress.AllowLoopback())
	}
	for _, in := range instances {
		base, err := url.Parse(strings.TrimRight(in.BaseURL, "/"))
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.ID, err)
		}
		client, err := egress.NewClient(base, opts...)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.ID, err)
		}
		r.instances[in.ID] = Call{InstanceID: in.ID, BaseURL: base, HTTP: client}
	}

	token := fileToken{path: cfg.TokenFile}
	if r.api, err = worker.NewClientWithResponses(cfg.CoreURL, worker.WithHTTPClient(r.coreHTTP), worker.WithRequestEditorFn(token.authorize)); err != nil {
		return nil, fmt.Errorf("worker API client: %w", err)
	}
	if r.tasks, err = meter.Float64Histogram("signalbox.worker.task.duration", metric.WithUnit("s"),
		metric.WithDescription("Time from lease to reported result.")); err != nil {
		return nil, err
	}
	return r, nil
}

// Ready reports whether a session is open.
func (r *Runner) Ready(context.Context) error {
	if !r.ready.Load() {
		return errors.New("no worker session")
	}
	return nil
}

// Run serves tasks until ctx ends. Tasks that have started are finished first.
func (r *Runner) Run(ctx context.Context) error {
	for attempt := 0; ctx.Err() == nil; attempt++ {
		started := time.Now()
		err := r.session(ctx)
		r.ready.Store(false)
		if ctx.Err() != nil {
			break // The session ended because the worker is stopping.
		}
		if time.Since(started) > time.Minute {
			attempt = 0
		}
		delay := backoff(attempt)
		slog.WarnContext(ctx, "worker session ended", "error", err, "retry_in", delay.String())
		sleep(ctx, delay)
	}
	return nil //nolint:nilerr // Stopping on request is not a failure.
}

func (r *Runner) session(ctx context.Context) error {
	s, err := r.open(ctx)
	if err != nil {
		return err
	}
	keysURL, err := url.Parse(s.DecisionKeysUrl)
	if err != nil || keysURL.Scheme != r.core.Scheme || keysURL.Host != r.core.Host {
		// Keys from another host would let that host sign decisions.
		return fmt.Errorf("decision keys URL is not on the core host")
	}
	verifier := &decision.Verifier{
		Keys:   decision.NewRemoteKeys(s.DecisionKeysUrl, r.coreHTTP),
		Issuer: r.cfg.DecisionIssuer,
		Zone:   r.cfg.Zone,
	}
	slog.InfoContext(ctx, "worker session opened", "session_id", s.Id, "instances", s.InstanceIds)
	r.ready.Store(true)

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return r.heartbeat(ctx, s) })
	for range r.cfg.Concurrency {
		g.Go(func() error { return r.lease(ctx, s, verifier) })
	}
	return g.Wait()
}

func (r *Runner) open(ctx context.Context) (*worker.WorkerSession, error) {
	m := r.adapter.Manifest()
	body := worker.WorkerSessionCreate{
		ImplementationId: m.ImplementationId, ImplementationVersion: m.Version,
		PackageDigest: r.cfg.PackageDigest, WorkerZone: r.cfg.Zone,
		Contracts: m.Contracts,
	}
	for id := range r.instances {
		body.InstanceIds = append(body.InstanceIds, id)
	}
	res, err := r.api.CreateWorkerSessionWithResponse(ctx, nil, body)
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	if res.JSON201 == nil {
		return nil, fmt.Errorf("open session: %w", problem(res.StatusCode(), res.Body))
	}
	return res.JSON201, nil
}

func (r *Runner) heartbeat(ctx context.Context, s *worker.WorkerSession) error {
	interval := max(time.Duration(s.HeartbeatSeconds)*time.Second, time.Second)
	expires := s.ExpiresAt
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		body := worker.HeartbeatCreate{Capacity: int32(r.cfg.Concurrency)} //nolint:gosec // Validated to be at most 256.
		for _, id := range s.InstanceIds {
			body.Instances = append(body.Instances, struct {
				Health     worker.HeartbeatCreateInstancesHealth `json:"health"`
				InstanceId string                                `json:"instance_id"`
			}{worker.HeartbeatCreateInstancesHealthHEALTHY, id})
		}
		res, err := r.api.CreateHeartbeatWithResponse(ctx, s.Id, nil, body)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			slog.WarnContext(ctx, "heartbeat failed", "error", err)
		case res.JSON200 != nil:
			expires = res.JSON200.SessionExpiresAt
			if res.JSON200.Drain {
				return fmt.Errorf("%w: core asked this worker to drain", errSession)
			}
		case res.StatusCode() < 500 && res.StatusCode() != http.StatusTooManyRequests:
			return fmt.Errorf("%w: %w", errSession, problem(res.StatusCode(), res.Body))
		}
		if time.Now().After(expires) {
			return errSession
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (r *Runner) lease(ctx context.Context, s *worker.WorkerSession, v *decision.Verifier) error {
	for failures := 0; ctx.Err() == nil; {
		res, err := r.api.CreateTaskLeaseWithResponse(ctx, nil, worker.TaskLeaseCreate{SessionId: s.Id, InstanceIds: s.InstanceIds})
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil && res.JSON201 != nil:
			failures = 0
			// Shutdown stops new leases but lets this task reach a clean outcome.
			r.process(context.WithoutCancel(ctx), v, res.JSON201)
		case err == nil && res.StatusCode() == http.StatusNoContent:
			failures = 0
		case err == nil && res.StatusCode() < 500 && res.StatusCode() != http.StatusTooManyRequests:
			return fmt.Errorf("%w: %w", errSession, problem(res.StatusCode(), res.Body))
		default:
			slog.WarnContext(ctx, "lease request failed", "error", err)
			sleep(ctx, backoff(failures))
			failures++
		}
	}
	return ctx.Err()
}

// problem describes an error response from core without copying its body.
func problem(status int, body []byte) error {
	var p worker.Problem
	if err := json.Unmarshal(body, &p); err != nil || p.Code == "" {
		return fmt.Errorf("core answered %d", status)
	}
	return fmt.Errorf("core answered %d %s (request %s)", status, p.Code, p.RequestId)
}

func backoff(attempt int) time.Duration {
	limit := min(time.Second<<min(attempt, 5), 30*time.Second)
	return limit/2 + rand.N(limit/2) //nolint:gosec // Jitter is not a secret.
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
