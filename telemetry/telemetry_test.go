package telemetry

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
)

func TestSetupCorrelatesAndRedactsLogs(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })

	var out bytes.Buffer
	shutdown, err := setup(t.Context(), Config{}, "test", "v0", &out)
	require.NoError(t, err)

	ctx, span := otel.Tracer("test").Start(t.Context(), "work")
	slog.With("api_token", "s3cret-a").WithGroup("request").InfoContext(ctx, "hello\nforged",
		"Authorization", "Bearer s3cret-b",
		slog.Group("nested", "password", "s3cret-c", "kept", "yes"),
		"long", strings.Repeat("x", 5000))
	span.End()
	require.NoError(t, shutdown(t.Context()))

	assert.NotContains(t, out.String(), "s3cret")
	assert.Equal(t, 1, strings.Count(out.String(), "\n"), "a newline in a message must not start a new log line")

	var line struct {
		Request struct {
			TraceID string `json:"trace_id"`
			Long    string `json:"long"`
			Nested  struct{ Kept string }
		}
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &line))
	assert.Equal(t, span.SpanContext().TraceID().String(), line.Request.TraceID)
	assert.Equal(t, "yes", line.Request.Nested.Kept)
	assert.Less(t, len(line.Request.Long), 2100)
}
