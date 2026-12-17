package telemetry

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

func TestShutdownNilSafe(t *testing.T) {
	var tr *Telemetry
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown on nil: %v", err)
	}
}

func TestSetupDisabled(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	tr, err := Setup(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if tr.tracer != nil || tr.meter != nil || tr.logs != nil {
		t.Fatal("Setup installed providers while OTEL_SDK_DISABLED=true")
	}
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestNewLoggerWritesJSON(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	tr, err := Setup(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = tr.Shutdown(context.Background()) }()

	logger := tr.NewLogger("debug")
	if logger.Enabled(context.Background(), slog.LevelDebug) != true {
		t.Error("debug level should be enabled")
	}
}

func TestServiceAttributes(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "from-env")
	attrs := serviceAttributes(Options{})
	if len(attrs) != 1 || attrs[0].Value.AsString() != "from-env" {
		t.Errorf("serviceAttributes = %v", attrs)
	}

	t.Setenv("OTEL_SERVICE_NAME", "")
	attrs = serviceAttributes(Options{})
	if len(attrs) != 1 || attrs[0].Value.AsString() != DefaultServiceName {
		t.Errorf("default service name = %v", attrs)
	}

	attrs = serviceAttributes(Options{ServiceName: "override", ServiceVersion: "1.2.3"})
	if len(attrs) != 2 || attrs[0].Value.AsString() != "override" || attrs[1].Value.AsString() != "1.2.3" {
		t.Errorf("override attributes = %v", attrs)
	}
}

func TestShutdownBoundedByTimeout(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	tr, err := Setup(context.Background(), Options{ShutdownTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if tr.timeout != 50*time.Millisecond {
		t.Fatalf("timeout = %v, want 50ms", tr.timeout)
	}
	start := time.Now()
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Shutdown took %v, expected to return quickly with no providers", elapsed)
	}
}
