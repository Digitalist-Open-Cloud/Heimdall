// Package diff compares what Heimdall observed with what it last recorded and
// classifies the result into changes and transitions worth alerting about.
//
// It is pure: no I/O, no clocks. The runner supplies the observation, the
// previous state and the alerting history; diff returns the events to send
// and the state to persist.
package diff

import (
	"sort"
	"time"

	"github.com/mikke/heimdall/internal/httpcheck"
	"github.com/mikke/heimdall/internal/state"
)

// Kind identifies what happened. It is the key used for cooldown bookkeeping
// and alert suppression.
type Kind string

const (
	// KindDNSChange means one or more record types differ from last time.
	KindDNSChange Kind = "dns_change"
	// KindUnreachable means the domain URL stopped answering as expected.
	KindUnreachable Kind = "unreachable"
	// KindRecovered means the domain URL is reachable again after being
	// unreachable.
	KindRecovered Kind = "recovered"
	// KindTLSExpiring means the certificate entered the warning window.
	KindTLSExpiring Kind = "tls_expiring"
	// KindTLSExpired means the certificate has already expired.
	KindTLSExpired Kind = "tls_expired"
)

// RecordChange describes how one record type changed.
type RecordChange struct {
	Type    string
	Added   []string
	Removed []string
	// Previous and Current hold the full sets, in case the alert wants them.
	Previous []string
	Current  []string
}

// Event is one alertable finding for a domain.
type Event struct {
	Kind    Kind
	Domain  string
	At      time.Time
	Records []RecordChange // KindDNSChange
	// Reachability (KindUnreachable / KindRecovered)
	StatusCode int
	ErrorKind  httpcheck.ErrorKind
	ErrorText  string
	FinalURL   string
	// TLS (KindTLSExpiring / KindTLSExpired)
	TLSExpiresInDays float64
	TLSNotAfter      time.Time
}

// Observation is what a single run saw for one domain. A nil pointer means
// the check did not succeed and the previous value must not be overwritten.
type Observation struct {
	Records map[string][]string
	// Reachability is the probe result; nil when the probe was skipped or
	// its outcome should not update state.
	Reachability *httpcheck.Result
	// Cert is the certificate seen, if any.
	Cert *httpcheck.Certificate
}

// Options tunes alerting behaviour.
type Options struct {
	// Cooldown suppresses repeating the same alert kind for the same domain
	// within this window. Zero disables suppression. Transitions that carry
	// their own edge (unreachable -> recovered) are not suppressed.
	Cooldown time.Duration
	// TLSWarnDays is the warning window for certificates.
	TLSWarnDays int
}

// Outcome is the result of comparing one domain's observation with its
// previous state.
type Outcome struct {
	// Events are the alerts to send, in a deterministic order.
	Events []Event
	// State is the domain state to persist. It only updates fields whose
	// check succeeded, and records notification times for sent events.
	State state.DomainState
}

// Compare diffs one domain. now is used for timestamps and cooldown maths.
func Compare(domain string, obs Observation, prev state.DomainState, hasPrev bool, now time.Time, opts Options) Outcome {
	out := Outcome{State: cloneDomainState(prev)}
	if out.State.Records == nil {
		out.State.Records = make(map[string][]string)
	}
	if out.State.LastNotified == nil {
		out.State.LastNotified = make(map[string]time.Time)
	}

	// --- DNS records -------------------------------------------------------
	if obs.Records != nil {
		var changes []RecordChange
		for rt, current := range obs.Records {
			previous, ok := prev.Records[rt]
			if !hasPrev || !ok {
				// First observation of this type for this domain: record it as
				// the baseline, never an alert.
				out.State.Records[rt] = append([]string(nil), current...)
				continue
			}
			added, removed := setDiff(previous, current)
			if len(added) == 0 && len(removed) == 0 {
				out.State.Records[rt] = append([]string(nil), current...)
				continue
			}
			changes = append(changes, RecordChange{
				Type:     rt,
				Added:    added,
				Removed:  removed,
				Previous: append([]string(nil), previous...),
				Current:  append([]string(nil), current...),
			})
			out.State.Records[rt] = append([]string(nil), current...)
		}
		sort.Slice(changes, func(i, j int) bool { return changes[i].Type < changes[j].Type })
		if len(changes) > 0 {
			out.Events = append(out.Events, Event{
				Kind:    KindDNSChange,
				Domain:  domain,
				At:      now,
				Records: changes,
			})
		}
	}

	// --- Reachability ------------------------------------------------------
	wasReachable := prev.Reachable
	reachabilityKnown := hasPrev
	if obs.Reachability != nil {
		r := obs.Reachability
		nowReachable := r.Reachable
		out.State.Reachable = nowReachable
		out.State.StatusCode = r.StatusCode
		if nowReachable {
			out.State.LastReachableAt = &now
		}
		if reachabilityKnown {
			switch {
			case !wasReachable && nowReachable:
				// Recovery is never suppressed: it is the good news side of an
				// earlier alert.
				out.Events = append(out.Events, Event{
					Kind:       KindRecovered,
					Domain:     domain,
					At:         now,
					StatusCode: r.StatusCode,
					FinalURL:   r.FinalURL,
				})
			case wasReachable && !nowReachable:
				out.Events = append(out.Events, Event{
					Kind:       KindUnreachable,
					Domain:     domain,
					At:         now,
					StatusCode: r.StatusCode,
					ErrorKind:  r.ErrorKind,
					ErrorText:  errorText(r),
					FinalURL:   r.FinalURL,
				})
			}
		}
		// Unchanged reachability needs no event.
	}

	// --- TLS ----------------------------------------------------------------
	if obs.Cert != nil && opts.TLSWarnDays > 0 {
		cert := obs.Cert
		out.State.TLSCert = &state.CertState{NotAfter: cert.NotAfter, Issuer: cert.Issuer}
		remaining := cert.ExpiresIn(now)
		days := remaining.Hours() / 24
		switch {
		case remaining <= 0:
			out.Events = append(out.Events, Event{
				Kind:             KindTLSExpired,
				Domain:           domain,
				At:               now,
				TLSExpiresInDays: days,
				TLSNotAfter:      cert.NotAfter,
			})
		case remaining < time.Duration(opts.TLSWarnDays)*24*time.Hour:
			// Warn once when entering the window, not on every run while
			// inside it: cooldown on the kind does that job.
			out.Events = append(out.Events, Event{
				Kind:             KindTLSExpiring,
				Domain:           domain,
				At:               now,
				TLSExpiresInDays: days,
				TLSNotAfter:      cert.NotAfter,
			})
		}
	}

	// --- Cooldown ----------------------------------------------------------
	out.Events = suppress(out.Events, prev, now, opts.Cooldown)
	for _, ev := range out.Events {
		out.State.LastNotified[string(ev.Kind)] = now
	}
	return out
}

// suppress drops events whose kind was already notified for this domain
// within the cooldown window. Recovery is always delivered.
func suppress(events []Event, prev state.DomainState, now time.Time, cooldown time.Duration) []Event {
	if cooldown <= 0 || len(events) == 0 {
		return events
	}
	kept := events[:0]
	for _, ev := range events {
		if ev.Kind != KindRecovered {
			if at, ok := prev.LastNotified[string(ev.Kind)]; ok && now.Sub(at) < cooldown {
				continue
			}
		}
		kept = append(kept, ev)
	}
	return kept
}

func setDiff(previous, current []string) (added, removed []string) {
	prevSet := make(map[string]struct{}, len(previous))
	for _, v := range previous {
		prevSet[v] = struct{}{}
	}
	curSet := make(map[string]struct{}, len(current))
	for _, v := range current {
		curSet[v] = struct{}{}
	}
	for _, v := range current {
		if _, ok := prevSet[v]; !ok {
			added = append(added, v)
		}
	}
	for _, v := range previous {
		if _, ok := curSet[v]; !ok {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func errorText(r *httpcheck.Result) string {
	if r.Err != nil {
		return r.Err.Error()
	}
	return ""
}

func cloneDomainState(in state.DomainState) state.DomainState {
	out := in
	if in.Records != nil {
		out.Records = make(map[string][]string, len(in.Records))
		for k, v := range in.Records {
			out.Records[k] = append([]string(nil), v...)
		}
	}
	if in.LastNotified != nil {
		out.LastNotified = make(map[string]time.Time, len(in.LastNotified))
		for k, v := range in.LastNotified {
			out.LastNotified[k] = v
		}
	}
	if in.LastReachableAt != nil {
		t := *in.LastReachableAt
		out.LastReachableAt = &t
	}
	if in.TLSCert != nil {
		c := *in.TLSCert
		out.TLSCert = &c
	}
	return out
}
