// Package slack delivers Heimdall alerts to a Slack incoming webhook.
//
// The client sends one Block Kit message per run, grouping all events for all
// domains, so a run that finds three problems produces one Slack post rather
// than three. Messages carry the OpenTelemetry trace id so an alert can be
// matched to its trace in the backend.
package slack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/mikke/heimdall/internal/diff"
	"github.com/mikke/heimdall/internal/telemetry"
)

// DefaultTimeout bounds a single webhook request.
const DefaultTimeout = 10 * time.Second

// Client posts alert messages to a Slack incoming webhook.
type Client struct {
	webhookURL string
	channel    string
	httpClient *http.Client
	tracer     trace.Tracer
}

// NewClient builds a Slack client. webhookURL must be a non-empty https URL;
// channel is optional (omit to use the webhook's configured channel).
func NewClient(webhookURL, channel string) (*Client, error) {
	if webhookURL == "" {
		return nil, fmt.Errorf("slack webhook URL is empty")
	}
	if !strings.HasPrefix(webhookURL, "https://") {
		return nil, fmt.Errorf("slack webhook URL must use https")
	}
	transport := otelhttp.NewTransport(http.DefaultTransport,
		otelhttp.WithSpanNameFormatter(func(_ string, _ *http.Request) string { return "slack.post" }),
	)
	return &Client{
		webhookURL: webhookURL,
		channel:    channel,
		httpClient: &http.Client{Timeout: DefaultTimeout, Transport: transport},
		tracer:     otel.GetTracerProvider().Tracer(telemetry.SlackScopeName),
	}, nil
}

// NewFromConfig reads the webhook URL from the environment variable named in
// webhookURLEnv, erroring if it is unset so a misconfigured deployment fails
// loudly instead of dropping alerts.
func NewFromConfig(webhookURLEnv, channel string, getenv func(string) string) (*Client, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	url := getenv(webhookURLEnv)
	if url == "" {
		return nil, fmt.Errorf("environment variable %s is empty or unset", webhookURLEnv)
	}
	return NewClient(url, channel)
}

// Notify sends one message containing all events. It implements the runner's
// Notifier interface.
func (c *Client) Notify(ctx context.Context, events []diff.Event) error {
	if len(events) == 0 {
		return nil
	}
	ctx, span := c.tracer.Start(ctx, "slack.notify",
		trace.WithAttributes(
			attribute.Int("slack.events", len(events)),
		),
	)
	defer span.End()

	payload := BuildPayload(events, c.channel, traceIDFrom(ctx))
	body, err := json.Marshal(payload)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "encode payload")
		return fmt.Errorf("encode slack payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.webhookURL, bytes.NewReader(body))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "build request")
		return fmt.Errorf("build slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "webhook request")
		// Do not wrap the error with the webhook URL: it is a secret.
		return fmt.Errorf("post to slack webhook: %w", redactURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("slack webhook returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		span.RecordError(err)
		span.SetStatus(codes.Error, "webhook rejected")
		return err
	}
	if trimmed := strings.TrimSpace(string(respBody)); trimmed != "" && !strings.EqualFold(trimmed, "ok") {
		err := fmt.Errorf("slack webhook rejected payload: %s", trimmed)
		span.RecordError(err)
		span.SetStatus(codes.Error, "webhook rejected")
		return err
	}
	return nil
}

// redactURLError strips the request URL from a net/http error so the webhook
// URL (whose path is the secret) never reaches logs. url.Error.Error()
// includes the full URL; the underlying cause is kept.
func redactURLError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Timeout() {
			return fmt.Errorf("%s: %w", uerr.Op, context.DeadlineExceeded)
		}
		return fmt.Errorf("%s: %w", uerr.Op, uerr.Err)
	}
	return err
}

func traceIDFrom(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}

// --- Block Kit payload -------------------------------------------------------

// Payload is the JSON body sent to a Slack incoming webhook.
type Payload struct {
	Channel     string  `json:"channel,omitempty"`
	Text        string  `json:"text"`
	Blocks      []Block `json:"blocks,omitempty"`
	Attachments []any   `json:"attachments,omitempty"`
}

// Block is a Block Kit block. Only the fields needed by Heimdall are
// modelled; other fields are omitted.
type Block struct {
	Type     string       `json:"type"`
	Text     *TextObject  `json:"text,omitempty"`
	Fields   []TextObject `json:"fields,omitempty"`
	Elements []Element    `json:"elements,omitempty"`
}

// TextObject is a Slack text object (mrkdwn or plain_text).
type TextObject struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Element is a block element (context text).
type Element struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// BuildPayload renders events into a Slack message.
//
// The message has a one-line summary, one section per domain with its events
// grouped, and a context footer with the trace id when one is available.
func BuildPayload(events []diff.Event, channel, traceID string) Payload {
	p := Payload{Channel: channel, Text: summary(events)}

	// Group by domain preserving the order domains first appeared.
	var order []string
	byDomain := make(map[string][]diff.Event)
	for _, ev := range events {
		if _, ok := byDomain[ev.Domain]; !ok {
			order = append(order, ev.Domain)
		}
		byDomain[ev.Domain] = append(byDomain[ev.Domain], ev)
	}

	for _, domain := range order {
		var lines []string
		for _, ev := range byDomain[domain] {
			lines = append(lines, renderEvent(ev))
		}
		p.Blocks = append(p.Blocks, Block{
			Type: "section",
			Text: &TextObject{Type: "mrkdwn", Text: "*" + domain + "*\n" + strings.Join(lines, "\n")},
		})
	}

	footer := "Heimdall • " + latestTime(events).UTC().Format(time.RFC3339)
	if traceID != "" {
		footer += " • trace `" + traceID + "`"
	}
	p.Blocks = append(p.Blocks, Block{
		Type:     "context",
		Elements: []Element{{Type: "mrkdwn", Text: footer}},
	})
	return p
}

func summary(events []diff.Event) string {
	domains := make(map[string]struct{})
	counts := make(map[diff.Kind]int)
	for _, ev := range events {
		domains[ev.Domain] = struct{}{}
		counts[ev.Kind]++
	}
	parts := make([]string, 0, len(domains))
	if n := len(domains); n == 1 {
		parts = append(parts, "Heimdall: 1 domain changed")
	} else {
		parts = append(parts, fmt.Sprintf("Heimdall: %d domains changed", n))
	}
	var kinds []string
	for _, k := range []diff.Kind{diff.KindUnreachable, diff.KindTLSExpired, diff.KindTLSExpiring, diff.KindDNSChange, diff.KindRecovered} {
		if counts[k] > 0 {
			kinds = append(kinds, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	if len(kinds) > 0 {
		parts = append(parts, strings.Join(kinds, ", "))
	}
	return strings.Join(parts, " — ")
}

func renderEvent(ev diff.Event) string {
	switch ev.Kind {
	case diff.KindDNSChange:
		var b strings.Builder
		b.WriteString("⚠️ *DNS records changed*")
		for _, ch := range ev.Records {
			b.WriteString("\n• `" + ch.Type + "`")
			for _, v := range ch.Added {
				b.WriteString(" `+" + v + "`")
			}
			for _, v := range ch.Removed {
				b.WriteString(" `-" + v + "`")
			}
		}
		return b.String()
	case diff.KindUnreachable:
		line := "🔴 *Unreachable*"
		if ev.StatusCode != 0 {
			line += fmt.Sprintf(" — HTTP %d", ev.StatusCode)
		}
		if ev.ErrorKind != "" {
			line += fmt.Sprintf(" (%s)", ev.ErrorKind)
		}
		if ev.ErrorText != "" {
			line += "\n`" + ev.ErrorText + "`"
		}
		return line
	case diff.KindRecovered:
		line := "✅ *Recovered*"
		if ev.StatusCode != 0 {
			line += fmt.Sprintf(" — HTTP %d", ev.StatusCode)
		}
		return line
	case diff.KindTLSExpiring:
		return fmt.Sprintf("🟡 *TLS certificate expires in %.1f days* (%s)", ev.TLSExpiresInDays, ev.TLSNotAfter.UTC().Format(time.RFC3339))
	case diff.KindTLSExpired:
		return fmt.Sprintf("🔴 *TLS certificate expired* (%s)", ev.TLSNotAfter.UTC().Format(time.RFC3339))
	default:
		return string(ev.Kind)
	}
}

func latestTime(events []diff.Event) time.Time {
	var latest time.Time
	for _, ev := range events {
		if ev.At.After(latest) {
			latest = ev.At
		}
	}
	return latest
}
