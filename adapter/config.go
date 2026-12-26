package adapter

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/coolguy1771/signalbox-sdk/diag"
	"github.com/coolguy1771/signalbox-sdk/telemetry"
)

// Config is read from environment variables that start with SIGNALBOX_.
type Config struct {
	CoreURL       string        `env:"CORE_URL,required"`
	TokenFile     string        `env:"WORKLOAD_TOKEN_FILE,required"`
	Zone          string        `env:"WORKER_ZONE,required"`
	PackageDigest string        `env:"PACKAGE_DIGEST,required"`
	InstancesFile string        `env:"INSTANCES_FILE,required"`
	CredentialDir string        `env:"CREDENTIAL_DIR,required"`
	Concurrency   int           `env:"CONCURRENCY" envDefault:"4"`
	CallTimeout   time.Duration `env:"CALL_TIMEOUT" envDefault:"20s"`

	// DecisionIssuer defaults to CoreURL.
	DecisionIssuer string `env:"DECISION_ISSUER"`

	// AllowInsecure permits plain HTTP and loopback addresses for development.
	AllowInsecure bool `env:"ALLOW_INSECURE"`

	Telemetry telemetry.Config
	Diag      diag.Config
}

// InstanceConfig names a provider installation that this worker may contact. The
// address comes from the operator and never from a task.
type InstanceConfig struct {
	ID      string `json:"id"`
	BaseURL string `json:"base_url"`
}

// LoadConfig reads the configuration.
func LoadConfig() (Config, error) {
	cfg, err := env.ParseAsWithOptions[Config](env.Options{Prefix: "SIGNALBOX_"})
	if err != nil {
		return cfg, err
	}
	if cfg.DecisionIssuer == "" {
		cfg.DecisionIssuer = cfg.CoreURL
	}
	return cfg, cfg.validate()
}

func (c Config) validate() error {
	u, err := url.Parse(c.CoreURL)
	if err != nil {
		return fmt.Errorf("SIGNALBOX_CORE_URL: %w", err)
	}
	if u.Scheme != "https" && !c.AllowInsecure {
		return fmt.Errorf("SIGNALBOX_CORE_URL must use https")
	}
	if c.Concurrency < 1 || c.Concurrency > 256 {
		return fmt.Errorf("SIGNALBOX_CONCURRENCY must be between 1 and 256")
	}
	if c.CallTimeout < time.Second || c.CallTimeout > 45*time.Second {
		return fmt.Errorf("SIGNALBOX_CALL_TIMEOUT must be between 1s and 45s, so that it fits in a lease")
	}
	return nil
}

func loadInstances(path string) ([]InstanceConfig, error) {
	b, err := os.ReadFile(path) //nolint:gosec // The operator sets this path.
	if err != nil {
		return nil, fmt.Errorf("read instances: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var instances []InstanceConfig
	if err := dec.Decode(&instances); err != nil {
		return nil, fmt.Errorf("parse instances: %w", err)
	}
	if len(instances) == 0 {
		return nil, fmt.Errorf("%s lists no instances", path)
	}
	return instances, nil
}
