// Package telemetry configures OpenTelemetry traces, metrics and logs, and
// continuous profiling, in the same way for every Signalbox process.
//
// Exporters follow the standard OTEL_* environment variables. A signal with no
// configured exporter is not exported, but spans still get IDs, so log lines can
// always be correlated.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"time"

	otelpyroscope "github.com/grafana/otel-profiling-go"
	"github.com/grafana/pyroscope-go"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	otelruntime "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
)

// Config selects what a process emits. Its fields are read from the environment.
type Config struct {
	LogLevel slog.Level `env:"LOG_LEVEL" envDefault:"INFO"`

	// PyroscopeURL enables continuous profiling when it is set.
	PyroscopeURL      string `env:"PYROSCOPE_URL"`
	PyroscopeUser     string `env:"PYROSCOPE_USER"`
	PyroscopePassword string `env:"PYROSCOPE_PASSWORD,unset"`

	// Mutex and block profiles are sampled: one in MutexFraction contention
	// events, and one block event per BlockRate of blocked time.
	MutexFraction int           `env:"PROFILE_MUTEX_FRACTION" envDefault:"100"`
	BlockRate     time.Duration `env:"PROFILE_BLOCK_RATE" envDefault:"1ms"`
}

// Shutdown flushes and stops everything Setup started.
type Shutdown func(context.Context) error

// Setup installs the global OpenTelemetry providers, the default logger and the
// profiler. Call the returned Shutdown before the process exits.
func Setup(ctx context.Context, cfg Config, service, version string) (Shutdown, error) {
	return setup(ctx, cfg, service, version, os.Stdout)
}

func setup(ctx context.Context, cfg Config, service, version string, out io.Writer) (_ Shutdown, err error) {
	var stops []Shutdown
	shutdown := func(ctx context.Context) error {
		var errs []error
		for i := len(stops) - 1; i >= 0; i-- {
			errs = append(errs, stops[i](ctx))
		}
		stops = nil
		return errors.Join(errs...)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, shutdown(ctx))
		}
	}()

	// Command-line arguments are left out: they are a common place to leak secrets.
	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(service), semconv.ServiceVersion(version)),
		resource.WithTelemetrySDK(), resource.WithHost(), resource.WithContainer(),
		resource.WithProcessPID(), resource.WithProcessRuntimeName(), resource.WithProcessRuntimeVersion(),
		resource.WithFromEnv(),
	)
	if err != nil && !errors.Is(err, resource.ErrPartialResource) && !errors.Is(err, resource.ErrSchemaURLConflict) {
		return nil, fmt.Errorf("build resource: %w", err)
	}

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))

	if err := setupLogs(ctx, cfg, res, service, out, &stops); err != nil {
		return nil, fmt.Errorf("set up logs: %w", err)
	}
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		slog.WarnContext(ctx, "OpenTelemetry error", "error", err)
	}))
	if err := setupTraces(ctx, cfg, res, &stops); err != nil {
		return nil, fmt.Errorf("set up traces: %w", err)
	}
	if err := setupMetrics(ctx, res, &stops); err != nil {
		return nil, fmt.Errorf("set up metrics: %w", err)
	}
	if err := setupProfiler(cfg, service, version, &stops); err != nil {
		return nil, fmt.Errorf("set up profiler: %w", err)
	}
	return shutdown, nil
}

func setupTraces(ctx context.Context, cfg Config, res *resource.Resource, stops *[]Shutdown) error {
	opts := []trace.TracerProviderOption{trace.WithResource(res)}
	if configured("TRACES") {
		exporter, err := autoexport.NewSpanExporter(ctx)
		if err != nil {
			return err
		}
		opts = append(opts, trace.WithBatcher(exporter))
	}
	provider := trace.NewTracerProvider(opts...)
	*stops = append(*stops, provider.Shutdown)
	if cfg.PyroscopeURL != "" {
		// Labels CPU samples with the span ID, so a slow span links to its profile.
		otel.SetTracerProvider(otelpyroscope.NewTracerProvider(provider))
		return nil
	}
	otel.SetTracerProvider(provider)
	return nil
}

func setupMetrics(ctx context.Context, res *resource.Resource, stops *[]Shutdown) error {
	opts := []metric.Option{metric.WithResource(res)}
	if configured("METRICS") {
		reader, err := autoexport.NewMetricReader(ctx)
		if err != nil {
			return err
		}
		opts = append(opts, metric.WithReader(reader))
	}
	provider := metric.NewMeterProvider(opts...)
	*stops = append(*stops, provider.Shutdown)
	otel.SetMeterProvider(provider)
	return otelruntime.Start()
}

func setupLogs(ctx context.Context, cfg Config, res *resource.Resource, service string, out io.Writer, stops *[]Shutdown) error {
	handler := slog.Handler(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: cfg.LogLevel}))
	if configured("LOGS") {
		exporter, err := autoexport.NewLogExporter(ctx)
		if err != nil {
			return err
		}
		provider := sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)))
		*stops = append(*stops, provider.Shutdown)
		otel.SetLoggerProvider(provider)
		handler = slog.NewMultiHandler(handler, minLevel{otelslog.NewHandler(service), cfg.LogLevel})
	}
	slog.SetDefault(slog.New(NewHandler(handler)))
	return nil
}

func setupProfiler(cfg Config, service, version string, stops *[]Shutdown) error {
	runtime.SetMutexProfileFraction(cfg.MutexFraction)
	runtime.SetBlockProfileRate(int(cfg.BlockRate.Nanoseconds()))
	if cfg.PyroscopeURL == "" {
		return nil
	}
	profiler, err := pyroscope.Start(pyroscope.Config{
		ApplicationName:   service,
		ServerAddress:     cfg.PyroscopeURL,
		BasicAuthUser:     cfg.PyroscopeUser,
		BasicAuthPassword: cfg.PyroscopePassword,
		Tags:              map[string]string{"version": version},
		Logger:            profilerLog{},
		ProfileTypes: append([]pyroscope.ProfileType{
			pyroscope.ProfileGoroutines,
			pyroscope.ProfileMutexCount, pyroscope.ProfileMutexDuration,
			pyroscope.ProfileBlockCount, pyroscope.ProfileBlockDuration,
		}, pyroscope.DefaultProfileTypes...),
	})
	if err != nil {
		return err
	}
	*stops = append(*stops, func(context.Context) error { return profiler.Stop() })
	return nil
}

// configured reports whether the environment names an exporter for a signal.
// Without this check the SDK would retry against localhost for ever.
func configured(signal string) bool {
	for _, name := range []string{"OTEL_" + signal + "_EXPORTER", "OTEL_EXPORTER_OTLP_" + signal + "_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

// profilerLog reports failed uploads, which the client would otherwise hide.
type profilerLog struct{}

func (profilerLog) Infof(string, ...any)  {}
func (profilerLog) Debugf(string, ...any) {}
func (profilerLog) Errorf(format string, args ...any) {
	slog.WarnContext(context.Background(), "profiler", "error", fmt.Sprintf(format, args...))
}
