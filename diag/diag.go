// Package diag serves health checks and profiles on listeners that are separate
// from the public API, as the OWASP REST Security cheat sheet recommends for
// management endpoints.
package diag

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"time"

	"golang.org/x/sync/errgroup"
)

// Config sets the listeners. An empty address disables one.
type Config struct {
	HealthAddr string `env:"HEALTH_ADDR" envDefault:":9090"`

	// PprofAddr must be a loopback address. Profiles expose memory contents, so
	// reach them through a port-forward and not over the network.
	PprofAddr string `env:"PPROF_ADDR" envDefault:"127.0.0.1:6060"`
}

// Check reports whether a dependency is usable.
type Check func(context.Context) error

// Run serves until ctx ends.
func Run(ctx context.Context, cfg Config, ready Check) error {
	g, ctx := errgroup.WithContext(ctx)
	if cfg.HealthAddr != "" {
		g.Go(func() error { return serve(ctx, cfg.HealthAddr, healthMux(ready), 10*time.Second) })
	}
	if cfg.PprofAddr != "" {
		if err := requireLoopback(cfg.PprofAddr); err != nil {
			return err
		}
		// A CPU profile or trace is written for as long as the caller asks.
		g.Go(func() error { return serve(ctx, cfg.PprofAddr, pprofMux(), 5*time.Minute) })
	}
	return g.Wait()
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("PPROF_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("PPROF_ADDR %q is not a loopback address", addr)
	}
	return nil
}

func healthMux(ready Check) *http.ServeMux {
	mux := http.NewServeMux()
	// Liveness ignores dependencies: restarting cannot repair a database.
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if ready != nil {
			if err := ready(ctx); err != nil {
				slog.WarnContext(ctx, "not ready", "error", err)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func pprofMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

func serve(ctx context.Context, addr string, h http.Handler, writeTimeout time.Duration) error {
	srv := &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: writeTimeout, IdleTimeout: time.Minute,
	}
	stop := context.AfterFunc(ctx, func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	defer stop()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("diagnostics listener %s: %w", addr, err)
	}
	return nil
}
