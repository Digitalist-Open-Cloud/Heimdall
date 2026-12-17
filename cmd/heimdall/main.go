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
	"encoding/json"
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
	"github.com/mikke/heimdall/internal/diff"
	"github.com/mikke/heimdall/internal/runner"
	"github.com/mikke/heimdall/internal/slack"
	"github.com/mikke/heimdall/internal/state"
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

	store := state.NewFileStore(cfg.StateFile)

	var notifier runner.Notifier
	if *dryRun {
		// Dry runs never call the webhook; print what would have been sent.
		notifier = runner.NotifierFunc(func(_ context.Context, events []diff.Event) error {
			payload := slack.BuildPayload(events, cfg.Slack.Channel, "")
			raw, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "slack payload (dry run, not sent):\n%s\n", raw)
			return nil
		})
	} else {
		client, err := slack.NewFromConfig(cfg.Slack.WebhookURLEnv, cfg.Slack.Channel, os.Getenv)
		if err != nil {
			// A deployment that cannot alert must fail loudly: exit 2 with an
			// explanation rather than running and silently dropping alerts.
			logger.Error("slack is not configured", "error", err, "env", cfg.Slack.WebhookURLEnv)
			return exitRuntime
		}
		notifier = client
	}

	runner, err := runner.New(cfg, store, logger, runner.Options{
		DryRun:   *dryRun,
		Notifier: notifier,
		// Cooldown: one alert of each kind per domain per interval window.
		Cooldown: time.Duration(cfg.IntervalMinutes) * time.Minute,
	})
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		return exitRuntime
	}

	logger.Info("heimdall starting",
		"version", version,
		"config", *configPath,
		"domains", len(cfg.Domains),
		"resolver", cfg.DNS.Resolver,
		"state_file", cfg.StateFile,
		"dry_run", *dryRun,
	)

	res, err := runner.Run(ctx)
	if err != nil {
		logger.Error("run failed", "error", err)
		return exitRuntime
	}
	logger.Info("run complete", "domains_checked", res.DomainsChecked, "events", len(res.Events), "dns_changes", res.DNSChanges)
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
