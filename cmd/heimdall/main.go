// Command heimdall watches DNS records and reachability for a list of domains
// and alerts to Slack when something changes or becomes unreachable.
//
// Heimdall is designed to run as a single-shot job (for example a Kubernetes
// CronJob). It loads the configuration, performs one run, flushes telemetry
// and exits with:
//
//	0  run completed
//	1  configuration or usage error
//	2  runtime error (telemetry setup failed, run failed, ...)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mikke/heimdall/internal/config"
	"github.com/mikke/heimdall/internal/dns"
	"github.com/mikke/heimdall/internal/httpcheck"
	"github.com/mikke/heimdall/internal/telemetry"
)

const (
	version = "0.1.0-dev"

	exitOK      = 0
	exitUsage   = 1
	exitRuntime = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("heimdall", flag.ContinueOnError)
	fs.SetOutput(stderr)

	configPath := fs.String("config", envOr("HEIMDALL_CONFIG", "/etc/heimdall/config.yaml"), "path to the configuration file")
	showVersion := fs.Bool("version", false, "print version and exit")
	dryRun := fs.Bool("dry-run", false, "check and report what would be alerted without sending anything")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return exitOK
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "heimdall: unexpected arguments: %v\n", fs.Args())
		return exitUsage
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		// Logging is not set up yet, and a config problem must reach the
		// operator on stderr even when stdout is collected.
		fmt.Fprintf(stderr, "heimdall: %v\n", err)
		if errors.Is(err, config.ErrReadConfig) || errors.Is(err, config.ErrParseConfig) || errors.Is(err, config.ErrInvalid) {
			return exitUsage
		}
		return exitRuntime
	}

	tel, telErr := telemetry.Setup(ctx, telemetry.Options{ServiceVersion: version})
	var logger *slog.Logger
	if telErr != nil {
		// Telemetry must never stop checks from running: fall back to local
		// JSON logging on stdout and carry on.
		logger = slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: parseLevel(cfg.LogLevel)}))
		logger.Warn("telemetry setup failed; continuing without OTLP export", "error", telErr)
	} else {
		logger = tel.NewLoggerWithWriter(stdout, cfg.LogLevel)
	}
	defer func() {
		if err := tel.Shutdown(ctx); err != nil {
			logger.Warn("telemetry shutdown failed", "error", err)
		}
	}()

	resolver, err := dns.New(cfg.DNS.Resolver, time.Duration(cfg.DNS.TimeoutSeconds)*time.Second)
	if err != nil {
		logger.Error("invalid DNS resolver configuration", "error", err)
		return exitRuntime
	}

	logger.Info("heimdall starting",
		"version", version,
		"config", *configPath,
		"domains", len(cfg.Domains),
		"resolver", resolver.Server(),
		"dry_run", *dryRun,
	)

	if *dryRun {
		// A dry run reports what the checks observe and sends nothing; no
		// state is written and no Slack request is made.
		dnsInst := dns.NewInstruments()
		httpInst := httpcheck.NewInstruments()
		checker := httpcheck.New(httpcheck.Options{
			Timeout:         cfg.HTTP.Timeout(),
			ExpectedStatus:  cfg.HTTP.ExpectedStatus,
			FollowRedirects: cfg.HTTP.FollowRedirectsEnabled(),
			UserAgent:       cfg.HTTP.UserAgent,
		})
		now := time.Now()
		for _, d := range cfg.Domains {
			for _, rt := range d.RecordTypes {
				res := dnsInst.Lookup(ctx, resolver, d.Name, rt)
				attrs := []any{"domain", d.Name, "record_type", rt, "status", string(res.Status)}
				switch {
				case res.Status == dns.StatusError:
					logger.Warn("DNS lookup failed", append(attrs, "records", res.Records, "error", res.Err)...)
				default:
					logger.Info("DNS lookup", append(attrs, "records", res.Records)...)
				}
			}
			res := httpInst.Check(ctx, checker, d.Name, d.URL, now)
			attrs := []any{"domain", d.Name, "url", d.URL, "reachable", res.Reachable, "status_code", res.StatusCode}
			if res.Err != nil {
				attrs = append(attrs, "error_kind", string(res.ErrorKind), "error", res.Err)
			}
			if cfg.HTTP.TLSCheckEnabled() && res.Cert != nil {
				days := res.Cert.ExpiresIn(now).Hours() / 24
				attrs = append(attrs, "tls_expires_in_days", days, "tls_expiring_soon", days < float64(cfg.HTTP.TLSWarnDays))
			}
			if res.Reachable {
				logger.Info("HTTP check", attrs...)
			} else {
				logger.Warn("HTTP check failed", attrs...)
			}
		}
	}

	// The checking pipeline (state, diffing, Slack) is added in later phases.
	logger.Info("run complete", "domains_checked", 0, "note", "diff and alerting not implemented yet")
	return exitOK
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
