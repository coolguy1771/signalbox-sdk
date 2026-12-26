package adapter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-sdk/credential"
	"github.com/coolguy1771/signalbox-sdk/decision"
)

const (
	phaseReconcile = "RECONCILE"
	reportAttempts = 5
	// leaseMargin is left over after a provider call, to report its result.
	leaseMargin = 5 * time.Second
	// outageRetry applies when a credential source is down. Nothing was submitted.
	outageRetry = 30 * time.Second
)

var fullSHA = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// errAbandon ends a task without a result. The lease then expires, and core
// decides what happens next from what it recorded.
var errAbandon = errors.New("task abandoned")

// process runs one leased task and reports its result.
func (r *Runner) process(ctx context.Context, v *decision.Verifier, lease *worker.TaskLease) {
	kind, _ := lease.Payload.Discriminator()
	ctx, span := tracer.Start(ctx, "task "+kind, trace.WithSpanKind(trace.SpanKindConsumer), trace.WithAttributes(
		attribute.String("signalbox.task.id", lease.TaskId),
		attribute.String("signalbox.task.phase", lease.Phase),
		attribute.String("signalbox.instance.id", lease.InstanceId),
		attribute.Int("signalbox.task.generation", int(lease.Generation)),
	))
	defer span.End()
	ctx, cancel := context.WithDeadline(ctx, lease.LeaseExpiresAt)
	defer cancel()
	started := time.Now()

	result, err := r.execute(ctx, v, lease)
	outcome := "ABANDONED"
	if err == nil {
		outcome = string(result.Outcome)
		err = r.report(ctx, lease, result)
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "task did not complete")
		slog.ErrorContext(ctx, "task did not complete", "task_id", lease.TaskId, "kind", kind, "error", err)
	}
	r.tasks.Record(ctx, time.Since(started).Seconds(), metric.WithAttributes(
		attribute.String("kind", kind), attribute.String("phase", lease.Phase), attribute.String("outcome", outcome)))
}

// execute returns the result to report. The order of its steps is the protocol:
// verify, get the credential, record the submission, and only then call out.
func (r *Runner) execute(ctx context.Context, v *decision.Verifier, lease *worker.TaskLease) (worker.TaskResultCreate, error) {
	call, ok := r.instances[lease.InstanceId]
	if !ok {
		return r.failed(ctx, lease, worker.TaskResultCreateErrorCodeDECISIONINVALID, 0, errors.New("this worker does not serve the instance")), nil
	}
	claims, err := v.Verify(ctx, lease)
	if errors.Is(err, decision.ErrInvalid) {
		return r.failed(ctx, lease, worker.TaskResultCreateErrorCodeDECISIONINVALID, 0, err), nil
	}
	if err != nil {
		return worker.TaskResultCreate{}, fmt.Errorf("%w: %w", errAbandon, err)
	}
	run, err := r.plan(lease)
	if err != nil {
		return r.failed(ctx, lease, worker.TaskResultCreateErrorCodePROVIDERINVALIDINPUT, 0, err), nil
	}

	req := credential.Request{LeaseID: lease.Id, TaskID: lease.TaskId, InstanceID: lease.InstanceId, Generation: lease.Generation, IdentityMode: string(claims.IdentityMode)}
	if claims.GrantId != nil {
		req.GrantID = *claims.GrantId
	}
	call.Credential, err = r.credentials.Credential(ctx, req)
	if errors.Is(err, credential.ErrRejected) {
		return r.failed(ctx, lease, worker.TaskResultCreateErrorCodeCREDENTIALREJECTED, 0, err), nil
	}
	if err != nil {
		return r.failed(ctx, lease, worker.TaskResultCreateErrorCodePROVIDERUNAVAILABLE, outageRetry, err), nil
	}

	submitted := lease.RequiresSubmission && lease.Phase != phaseReconcile
	if submitted {
		if err := r.submit(ctx, lease); err != nil {
			return worker.TaskResultCreate{}, fmt.Errorf("%w: submission: %w", errAbandon, err)
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, r.cfg.CallTimeout)
	defer cancel()
	result, err := run(callCtx, call)
	if err != nil {
		return r.classify(ctx, lease, submitted, err), nil
	}
	return result, nil
}

type step func(context.Context, Call) (worker.TaskResultCreate, error)

// plan selects the adapter method for a payload and phase.
func (r *Runner) plan(lease *worker.TaskLease) (step, error) {
	payload, err := lease.Payload.ValueByDiscriminator()
	if err != nil {
		return nil, err
	}
	switch task := payload.(type) {
	case worker.CreateRunTask:
		if lease.Phase == phaseReconcile {
			if a, ok := r.adapter.(PipelineRunFinder); ok {
				return func(ctx context.Context, c Call) (worker.TaskResultCreate, error) {
					n, err := a.FindPipelineRun(ctx, c, task)
					return succeeded(lease, n), err
				}, nil
			}
			break
		}
		if a, ok := r.adapter.(PipelineRunCreator); ok {
			return func(ctx context.Context, c Call) (worker.TaskResultCreate, error) {
				n, err := a.CreatePipelineRun(ctx, c, task)
				return succeeded(lease, n), err
			}, nil
		}
	case worker.CancelRunTask:
		if a, ok := r.adapter.(PipelineRunCanceller); ok && lease.Phase != phaseReconcile {
			return func(ctx context.Context, c Call) (worker.TaskResultCreate, error) {
				return succeeded(lease, Native{}), a.CancelPipelineRun(ctx, c, task)
			}, nil
		}
	case worker.ResolveRefTask:
		if a, ok := r.adapter.(RefResolver); ok {
			return func(ctx context.Context, c Call) (worker.TaskResultCreate, error) {
				sha, err := a.ResolveRef(ctx, c, task)
				if err != nil {
					return worker.TaskResultCreate{}, err
				}
				if !fullSHA.MatchString(sha) {
					return worker.TaskResultCreate{}, errors.New("adapter returned an invalid commit SHA")
				}
				out := worker.TaskResultCreate_Output{}
				err = out.FromRefOutput(worker.RefOutput{Kind: worker.RefOutputKindREF, CommitSha: sha})
				result := succeeded(lease, Native{})
				result.Output = &out
				return result, err
			}, nil
		}
	}
	if lease.Phase == phaseReconcile {
		// The adapter cannot look, so the outcome stays open.
		return func(context.Context, Call) (worker.TaskResultCreate, error) {
			return worker.TaskResultCreate{}, errors.New("adapter cannot reconcile this task")
		}, nil
	}
	return nil, fmt.Errorf("adapter does not implement %T", payload)
}

// classify maps an adapter error to an outcome.
func (r *Runner) classify(ctx context.Context, lease *worker.TaskLease, submitted bool, err error) worker.TaskResultCreate {
	if lease.Phase == phaseReconcile && errors.Is(err, ErrProvenAbsent) {
		slog.InfoContext(ctx, "earlier write proven absent", "task_id", lease.TaskId)
		return outcome(lease, worker.TaskResultCreateOutcomePROVENABSENT)
	}
	var refused *Refused
	if errors.As(err, &refused) {
		return r.failed(ctx, lease, refused.Code, refused.RetryAfter, err)
	}
	if submitted {
		// The provider may have acted. Only reconciliation may settle this.
		slog.WarnContext(ctx, "write outcome is unknown", "task_id", lease.TaskId, "error", err)
		return outcome(lease, worker.TaskResultCreateOutcomeAMBIGUOUS)
	}
	return r.failed(ctx, lease, worker.TaskResultCreateErrorCodePROVIDERUNAVAILABLE, outageRetry, err)
}

// submit records that the provider call is about to start. Repeating it with the
// same generation returns the first record, so a lost response is safe.
func (r *Runner) submit(ctx context.Context, lease *worker.TaskLease) error {
	if time.Until(lease.LeaseExpiresAt) < r.cfg.CallTimeout+leaseMargin {
		return errors.New("not enough lease time remains")
	}
	body := worker.SubmissionCreate{
		LeaseId: lease.Id, Generation: lease.Generation,
		CallTimeoutSeconds: int32(r.cfg.CallTimeout / time.Second), //nolint:gosec // Validated to be at most 45.
	}
	return retry(ctx, func() (bool, error) {
		res, err := r.api.CreateSubmissionWithResponse(ctx, lease.TaskId, nil, body)
		if err != nil {
			return true, err
		}
		if res.JSON201 == nil {
			return res.StatusCode() >= 500, problem(res.StatusCode(), res.Body)
		}
		if time.Until(lease.LeaseExpiresAt) < r.cfg.CallTimeout {
			return false, errors.New("submission took too long")
		}
		return false, nil
	})
}

// report commits a result. Repeating an identical result is safe.
func (r *Runner) report(ctx context.Context, lease *worker.TaskLease, body worker.TaskResultCreate) error {
	return retry(ctx, func() (bool, error) {
		res, err := r.api.CreateTaskResultWithResponse(ctx, lease.TaskId, nil, body)
		if err != nil {
			return true, err
		}
		if res.JSON200 == nil {
			return res.StatusCode() >= 500 || res.StatusCode() == http.StatusTooManyRequests, problem(res.StatusCode(), res.Body)
		}
		return false, nil
	})
}

func retry(ctx context.Context, do func() (again bool, err error)) error {
	var last error
	for attempt := range reportAttempts {
		again, err := do()
		if err == nil || !again {
			return err
		}
		last = err
		sleep(ctx, backoff(attempt)/4)
		if ctx.Err() != nil {
			break
		}
	}
	return last
}

func outcome(lease *worker.TaskLease, o worker.TaskResultCreateOutcome) worker.TaskResultCreate {
	return worker.TaskResultCreate{LeaseId: lease.Id, Generation: lease.Generation, Outcome: o}
}

func succeeded(lease *worker.TaskLease, n Native) worker.TaskResultCreate {
	result := outcome(lease, worker.TaskResultCreateOutcomeSUCCEEDED)
	if n.ID == "" {
		return result
	}
	native := &struct {
		ActualRevision *string `json:"actual_revision,omitempty"`
		NativeId       string  `json:"native_id"`
		NativeUrl      *string `json:"native_url,omitempty"`
	}{NativeId: n.ID}
	if n.URL != "" {
		native.NativeUrl = &n.URL
	}
	if fullSHA.MatchString(n.Revision) {
		native.ActualRevision = &n.Revision
	}
	result.Native = native
	return result
}

func (r *Runner) failed(ctx context.Context, lease *worker.TaskLease, code Code, after time.Duration, cause error) worker.TaskResultCreate {
	if lease.Phase == phaseReconcile {
		// FAILED would close the operation, but this failure is about the lookup and
		// says nothing about the write that is being reconciled.
		slog.WarnContext(ctx, "could not reconcile", "task_id", lease.TaskId, "code", string(code), "error", cause)
		return outcome(lease, worker.TaskResultCreateOutcomeAMBIGUOUS)
	}
	slog.WarnContext(ctx, "task failed", "task_id", lease.TaskId, "code", string(code), "error", cause)
	result := outcome(lease, worker.TaskResultCreateOutcomeFAILED)
	result.Error = &struct {
		Code              worker.TaskResultCreateErrorCode `json:"code"`
		RetryAfterSeconds *int32                           `json:"retry_after_seconds,omitempty"`
	}{Code: code}
	if after > 0 {
		seconds := int32(min(after, time.Hour) / time.Second)
		result.Error.RetryAfterSeconds = &seconds
	}
	return result
}
