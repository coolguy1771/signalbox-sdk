package adapter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/coolguy1771/signalbox-sdk/credential"
	"github.com/coolguy1771/signalbox-sdk/diag"
	"github.com/coolguy1771/signalbox-sdk/telemetry"
)

// Main runs an adapter as a worker process and exits when it is told to stop.
func Main(a Adapter) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := serve(ctx, a)
	stop()
	if err != nil {
		slog.Error("worker stopped", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, a Adapter) (err error) {
	cfg, err := LoadConfig()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	m := a.Manifest()
	shutdown, err := telemetry.Setup(ctx, cfg.Telemetry, "signalbox-adapter-"+m.ImplementationId, m.Version)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = errors.Join(err, shutdown(ctx))
	}()

	instances, err := loadInstances(cfg.InstancesFile)
	if err != nil {
		return err
	}
	runner, err := NewRunner(cfg, a, credential.Files{Dir: cfg.CredentialDir}, instances)
	if err != nil {
		return err
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return diag.Run(ctx, cfg.Diag, runner.Ready) })
	g.Go(func() error { return runner.Run(ctx) })
	return g.Wait()
}
