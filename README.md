# signalbox-sdk

The runtime for Signalbox adapters. An adapter implements a manifest and the
capability interfaces it supports; the SDK runs the worker protocol.

| Package | Purpose |
|---|---|
| `adapter` | Sessions, leases, submissions, reconciliation, outcomes |
| `adapter/adaptertest` | Checks that a manifest matches the code |
| `decision` | Verifies the signed decision in each lease |
| `credential` | Credential sources |
| `egress` | HTTP client that reaches one provider only |
| `telemetry` | OpenTelemetry traces, metrics and logs; profiling |
| `diag` | Health and pprof listeners |

## Writing an adapter

```go
func main() { adapter.Main(myadapter.Adapter{}) }
```

1. Implement `adapter.Adapter`, and for example `PipelineRunCreator` and
   `PipelineRunFinder`.
2. Return `*adapter.Refused` only when the provider certainly did not act. Return
   any other error when you are not sure: the SDK reports it as `AMBIGUOUS`, and core
   looks for the run before it tries again.
3. Return `adapter.ErrProvenAbsent` only after a complete search. Core starts the
   work again on that answer, so a wrong one creates a duplicate.
4. Check before the write that the correlation ID will be findable afterwards.
5. Call `adaptertest.CheckManifest` in a test.

## Configuration

| Variable | Meaning |
|---|---|
| `SIGNALBOX_CORE_URL` | Worker API of core |
| `SIGNALBOX_WORKLOAD_TOKEN_FILE` | Workload token. It is read again when it changes |
| `SIGNALBOX_WORKER_ZONE` | Zone of this worker |
| `SIGNALBOX_PACKAGE_DIGEST` | Digest that an operator approved |
| `SIGNALBOX_INSTANCES_FILE` | `[{"id":"…","base_url":"https://…"}]` |
| `SIGNALBOX_CREDENTIAL_DIR` | `<instance>/SERVICE` holds `user:token` or a token |
| `SIGNALBOX_CONCURRENCY`, `SIGNALBOX_CALL_TIMEOUT` | Defaults 4 and 20s |
| `SIGNALBOX_ALLOW_INSECURE` | Plain HTTP and loopback, for development |

### Telemetry and profiling

These apply to every Signalbox process.

| Variable | Meaning |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` and other `OTEL_*` | Standard OpenTelemetry settings. Nothing is exported unless they are set |
| `SIGNALBOX_LOG_LEVEL` | Default `INFO` |
| `SIGNALBOX_PYROSCOPE_URL` | Continuous profiling, linked to trace spans |
| `SIGNALBOX_PROFILE_MUTEX_FRACTION`, `SIGNALBOX_PROFILE_BLOCK_RATE` | Contention profiles |
| `SIGNALBOX_HEALTH_ADDR` | `/livez` and `/readyz`, default `:9090` |
| `SIGNALBOX_PPROF_ADDR` | pprof, default `127.0.0.1:6060`. It must be a loopback address |

```sh
go tool pprof http://127.0.0.1:6060/debug/pprof/profile
```
