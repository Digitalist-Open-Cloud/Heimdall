// Package telemetry wires OpenTelemetry traces, metrics and logs for Heimdall.
//
// Everything is configured through the standard OTEL_* environment variables
// (OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES,
// OTEL_TRACES_SAMPLER, ...). When OTEL_SDK_DISABLED=true no providers are
// installed and the global no-op implementations are used.
//
// Heimdall runs as a short-lived job, so every provider is flushed and shut
// down with a bounded timeout on exit; see Shutdown.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// DefaultServiceName is used when OTEL_SERVICE_NAME is not set.
const DefaultServiceName = "heimdall"

// Instrumentation scope names. One per package that creates spans or metrics,
// matching the Go import path of the package.
const (
	DNSScopeName       = "github.com/mikke/heimdall/internal/dns"
	HTTPCheckScopeName = "github.com/mikke/heimdall/internal/httpcheck"
	RunnerScopeName    = "github.com/mikke/heimdall/internal/runner"
	SlackScopeName     = "github.com/mikke/heimdall/internal/slack"
)

// DefaultShutdownTimeout bounds how long Shutdown waits for exporters to flush.
const DefaultShutdownTimeout = 5 * time.Second

// Options configures the telemetry bootstrap.
type Options struct {
	// ServiceName overrides OTEL_SERVICE_NAME. Empty keeps the environment
	// value or DefaultServiceName.
	ServiceName string
	// ServiceVersion is reported as service.version.
	ServiceVersion string
	// ShutdownTimeout overrides DefaultShutdownTimeout.
	ShutdownTimeout time.Duration
}

// Telemetry owns the SDK providers installed by Setup. It is safe to call
// Shutdown on a nil Telemetry: it is a no-op.
type Telemetry struct {
	tracer  *sdktrace.TracerProvider
	meter   *sdkmetric.MeterProvider
	logs    *sdklog.LoggerProvider
	timeout time.Duration
}

// Setup installs the OpenTelemetry tracer, meter and logger providers and the
// W3C propagators. On error, any partially created providers are shut down
// and the global no-op defaults remain in place.
//
// OTLP export is only enabled when OTEL_EXPORTER_OTLP_ENDPOINT (or a
// signal-specific override) is set. Without an endpoint the local JSON logger
// still works and no exporters are started, so a misconfigured collector can
// neither delay nor fail a run.
func Setup(ctx context.Context, opts Options) (*Telemetry, error) {
	t := &Telemetry{timeout: opts.ShutdownTimeout}
	if t.timeout <= 0 {
		t.timeout = DefaultShutdownTimeout
	}
	if strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return t, nil
	}
	if !otlpConfigured() {
		return t, nil
	}

	res, err := resource.New(ctx,
		resource.WithFromEnv(),
		resource.WithTelemetrySDK(),
		resource.WithHost(),
		resource.WithAttributes(serviceAttributes(opts)...),
	)
	if err != nil && res == nil {
		return nil, fmt.Errorf("build resource: %w", err)
	}

	traceExp, err := otlptracegrpc.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("trace exporter: %w", err)
	}
	metricExp, err := otlpmetricgrpc.New(ctx)
	if err != nil {
		_ = traceExp.Shutdown(ctx)
		return nil, fmt.Errorf("metric exporter: %w", err)
	}
	logExp, err := otlploggrpc.New(ctx)
	if err != nil {
		_ = traceExp.Shutdown(ctx)
		_ = metricExp.Shutdown(ctx)
		return nil, fmt.Errorf("log exporter: %w", err)
	}

	t.tracer = sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithBatcher(traceExp,
			sdktrace.WithBatchTimeout(500*time.Millisecond),
		),
	)
	t.meter = sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp,
			sdkmetric.WithInterval(5*time.Second),
		)),
	)
	t.logs = sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(logExp,
			sdklog.WithExportInterval(500*time.Millisecond),
		)),
	)

	otel.SetTracerProvider(t.tracer)
	otel.SetMeterProvider(t.meter)
	global.SetLoggerProvider(t.logs)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	return t, nil
}

func otlpConfigured() bool {
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
	} {
		if os.Getenv(key) != "" {
			return true
		}
	}
	return false
}

func serviceAttributes(opts Options) []attribute.KeyValue {
	name := opts.ServiceName
	if name == "" {
		name = os.Getenv("OTEL_SERVICE_NAME")
	}
	if name == "" {
		name = DefaultServiceName
	}
	attrs := []attribute.KeyValue{semconv.ServiceName(name)}
	if opts.ServiceVersion != "" {
		attrs = append(attrs, semconv.ServiceVersion(opts.ServiceVersion))
	}
	return attrs
}

// NewLogger returns a JSON slog.Logger writing to stdout. When an
// OpenTelemetry logger provider has been installed, records are also exported
// over OTLP with trace and span context attached.
func (t *Telemetry) NewLogger(level string) *slog.Logger {
	return t.NewLoggerWithWriter(os.Stdout, level)
}

// NewLoggerWithWriter is NewLogger with a configurable local destination.
// OTLP export, when enabled, is unaffected by the writer.
func (t *Telemetry) NewLoggerWithWriter(w io.Writer, level string) *slog.Logger {
	var h slog.Handler = slog.NewJSONHandler(w, &slog.HandlerOptions{Level: parseLevel(level)})
	if t != nil && t.logs != nil {
		h = newFanoutHandler(h, otelslog.NewHandler("heimdall", otelslog.WithLoggerProvider(t.logs)))
	}
	return slog.New(h)
}

// Shutdown flushes and stops the providers, bounded by the configured timeout.
// Errors from individual providers are joined.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.timeout)
	defer cancel()

	var errs []error
	if t.logs != nil {
		if err := t.logs.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("log provider: %w", err))
		}
	}
	if t.meter != nil {
		if err := t.meter.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("meter provider: %w", err))
		}
	}
	if t.tracer != nil {
		if err := t.tracer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("tracer provider: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
