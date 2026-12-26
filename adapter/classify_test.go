package adapter

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/worker"
)

// These rules decide whether a build can run twice or be lost.
func TestClassify(t *testing.T) {
	t.Parallel()
	refused := &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERTHROTTLED, RetryAfter: time.Minute}
	timeout := errors.New("i/o timeout")

	for _, tc := range []struct {
		name      string
		phase     string
		submitted bool
		err       error
		want      worker.TaskResultCreateOutcome
	}{
		{"definite refusal after submission", "EXECUTE", true, refused, worker.TaskResultCreateOutcomeFAILED},
		{"unclear response after submission", "EXECUTE", true, timeout, worker.TaskResultCreateOutcomeAMBIGUOUS},
		{"unclear response to a read", "EXECUTE", false, timeout, worker.TaskResultCreateOutcomeFAILED},
		{"absence cannot be proven while executing", "EXECUTE", true, ErrProvenAbsent, worker.TaskResultCreateOutcomeAMBIGUOUS},
		{"absence proven while reconciling", "RECONCILE", false, ErrProvenAbsent, worker.TaskResultCreateOutcomePROVENABSENT},
		{"lookup refused while reconciling", "RECONCILE", false, refused, worker.TaskResultCreateOutcomeAMBIGUOUS},
		{"lookup unclear while reconciling", "RECONCILE", false, timeout, worker.TaskResultCreateOutcomeAMBIGUOUS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &Runner{}
			got := r.classify(t.Context(), &worker.TaskLease{Id: "l", Generation: 1, Phase: tc.phase}, tc.submitted, tc.err)
			assert.Equal(t, tc.want, got.Outcome)
			assert.Equal(t, tc.want == worker.TaskResultCreateOutcomeFAILED, got.Error != nil)
		})
	}
}

func TestCheckResponse(t *testing.T) {
	t.Parallel()
	check := func(status int, header http.Header) error {
		return CheckResponse(&Response{StatusCode: status, Header: header})
	}
	require.NoError(t, check(201, nil))

	var refused *Refused
	for status, code := range map[int]Code{
		400: worker.TaskResultCreateErrorCodePROVIDERINVALIDINPUT,
		401: worker.TaskResultCreateErrorCodeCREDENTIALREJECTED,
		403: worker.TaskResultCreateErrorCodePROVIDERDENIED,
		404: worker.TaskResultCreateErrorCodePROVIDERNOTFOUND,
		429: worker.TaskResultCreateErrorCodePROVIDERTHROTTLED,
	} {
		require.ErrorAs(t, check(status, http.Header{}), &refused, status)
		assert.Equal(t, code, refused.Code, status)
	}
	require.ErrorAs(t, check(403, http.Header{"Retry-After": {"7"}}), &refused)
	assert.Equal(t, 7*time.Second, refused.RetryAfter)

	for _, status := range []int{302, 408, 500, 502, 504} {
		err := check(status, http.Header{})
		require.Error(t, err, status)
		assert.NotErrorAs(t, err, new(*Refused), "%d leaves the outcome open", status)
	}
}
