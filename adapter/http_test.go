package adapter

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/worker"
)

func TestNotSentMakesAnUnclearErrorCertain(t *testing.T) {
	t.Parallel()
	require.NoError(t, NotSent(nil))
	var refused *Refused
	require.ErrorAs(t, NotSent(errors.New("timeout")), &refused)
	assert.Equal(t, worker.TaskResultCreateErrorCodePROVIDERUNAVAILABLE, refused.Code)
	denied := &Refused{Code: worker.TaskResultCreateErrorCodePROVIDERDENIED}
	assert.Same(t, denied, NotSent(denied))
}

type empty struct{}

func (empty) Manifest() Manifest { return Manifest{} }

func TestRunnerNeedsAContract(t *testing.T) {
	t.Parallel()
	_, err := NewRunner(Config{CoreURL: "https://core.example"}, empty{}, nil, nil)
	require.ErrorContains(t, err, "contracts")
}
