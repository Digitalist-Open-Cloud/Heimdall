package diff

import (
	"errors"
	"testing"
	"time"

	"github.com/mikke/heimdall/internal/httpcheck"
	"github.com/mikke/heimdall/internal/state"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func prevDomain() state.DomainState {
	return state.DomainState{
		Records: map[string][]string{
			"A":    {"203.0.113.10", "203.0.113.20"},
			"AAAA": {"2001:db8::1"},
		},
		Reachable:       true,
		StatusCode:      200,
		LastReachableAt: &t0,
	}
}

func kinds(events []Event) []Kind {
	out := make([]Kind, len(events))
	for i, ev := range events {
		out[i] = ev.Kind
	}
	return out
}

func assertKinds(t *testing.T, events []Event, want ...Kind) {
	t.Helper()
	got := kinds(events)
	if len(got) != len(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events = %v, want %v", got, want)
		}
	}
}

func okProbe() *httpcheck.Result {
	return &httpcheck.Result{Reachable: true, StatusCode: 200, FinalURL: "https://example.com/"}
}

func TestBaselineProducesNoEvents(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.10"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, state.DomainState{}, false, t0, Options{Cooldown: time.Hour, TLSWarnDays: 14})
	if len(out.Events) != 0 {
		t.Fatalf("baseline events = %v, want none", kinds(out.Events))
	}
	if len(out.State.Records["A"]) != 1 || out.State.Records["A"][0] != "203.0.113.10" {
		t.Errorf("baseline records = %v", out.State.Records)
	}
	if !out.State.Reachable || out.State.LastReachableAt == nil {
		t.Errorf("baseline reachability = %+v", out.State)
	}
	if len(out.State.LastNotified) != 0 {
		t.Errorf("LastNotified = %v, want empty", out.State.LastNotified)
	}
}

func TestBaselineWithUnreachableDoesNotAlert(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.10"}},
		Reachability: &httpcheck.Result{Reachable: false, ErrorKind: httpcheck.ErrConnect, Err: errors.New("refused")},
	}
	out := Compare("example.com", obs, state.DomainState{}, false, t0, Options{})
	if len(out.Events) != 0 {
		t.Fatalf("first-run unreachable should only record state, got %v", kinds(out.Events))
	}
	if out.State.Reachable {
		t.Error("State.Reachable = true, want false recorded")
	}
}

func TestNoChangeNoEvents(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.20", "203.0.113.10"}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0.Add(time.Minute), Options{Cooldown: time.Hour})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want none", kinds(out.Events))
	}
}

func TestDNSChangeAddedRemovedReplaced(t *testing.T) {
	obs := Observation{
		Records: map[string][]string{
			"A":    {"203.0.113.10", "203.0.113.30"}, // .20 replaced by .30
			"AAAA": {"2001:db8::1"},
		},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0.Add(time.Minute), Options{Cooldown: time.Hour})
	assertKinds(t, out.Events, KindDNSChange)
	ch := out.Events[0].Records
	if len(ch) != 1 || ch[0].Type != "A" {
		t.Fatalf("records changed = %+v", ch)
	}
	if len(ch[0].Added) != 1 || ch[0].Added[0] != "203.0.113.30" {
		t.Errorf("Added = %v", ch[0].Added)
	}
	if len(ch[0].Removed) != 1 || ch[0].Removed[0] != "203.0.113.20" {
		t.Errorf("Removed = %v", ch[0].Removed)
	}
	if len(ch[0].Previous) != 2 || len(ch[0].Current) != 2 {
		t.Errorf("Previous/Current = %v / %v", ch[0].Previous, ch[0].Current)
	}
	if len(out.State.Records["A"]) != 2 || out.State.Records["A"][1] != "203.0.113.30" {
		t.Errorf("state records = %v", out.State.Records["A"])
	}
	if _, ok := out.State.LastNotified[string(KindDNSChange)]; !ok {
		t.Error("LastNotified missing dns_change")
	}
}

func TestDNSChangeAddedOnly(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.10", "203.0.113.20", "203.0.113.30"}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{})
	assertKinds(t, out.Events, KindDNSChange)
	if a := out.Events[0].Records[0].Added; len(a) != 1 || a[0] != "203.0.113.30" {
		t.Errorf("Added = %v", a)
	}
	if r := out.Events[0].Records[0].Removed; len(r) != 0 {
		t.Errorf("Removed = %v, want none", r)
	}
}

func TestDNSChangeEmptyRecordSet(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{})
	assertKinds(t, out.Events, KindDNSChange)
	ch := out.Events[0].Records[0]
	if len(ch.Removed) != 2 || len(ch.Added) != 0 {
		t.Errorf("changed = %+v, want both A records removed", ch)
	}
}

func TestDNSChangeMultipleTypesSorted(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"AAAA": {}, "A": {"203.0.113.99"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{})
	if len(out.Events) != 1 || len(out.Events[0].Records) != 2 {
		t.Fatalf("events = %+v", out.Events)
	}
	if out.Events[0].Records[0].Type != "A" || out.Events[0].Records[1].Type != "AAAA" {
		t.Errorf("change order = %s, %s, want A then AAAA", out.Events[0].Records[0].Type, out.Events[0].Records[1].Type)
	}
}

func TestNewRecordTypeIsBaseline(t *testing.T) {
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.10", "203.0.113.20"}, "AAAA": {"2001:db8::1"}, "CNAME": {"edge.example.com"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want none for a newly added record type", kinds(out.Events))
	}
	if got := out.State.Records["CNAME"]; len(got) != 1 || got[0] != "edge.example.com" {
		t.Errorf("CNAME state = %v", got)
	}
}

func TestFailedLookupKeepsPreviousRecords(t *testing.T) {
	prev := prevDomain()
	obs := Observation{Reachability: okProbe()} // Records nil: lookups failed
	out := Compare("example.com", obs, prev, true, t0.Add(time.Minute), Options{})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want none when lookup failed", kinds(out.Events))
	}
	if got := out.State.Records["A"]; len(got) != 2 || got[0] != "203.0.113.10" {
		t.Errorf("records = %v, want previous preserved", got)
	}
}

func TestUnreachableFiresOnTransitionOnly(t *testing.T) {
	probe := &httpcheck.Result{Reachable: false, StatusCode: 503, ErrorKind: httpcheck.ErrStatus, Err: errors.New("unexpected status 503"), FinalURL: "https://example.com/"}
	obs := Observation{Records: prevDomain().Records, Reachability: probe}

	out := Compare("example.com", obs, prevDomain(), true, t0.Add(time.Minute), Options{Cooldown: time.Hour})
	assertKinds(t, out.Events, KindUnreachable)
	ev := out.Events[0]
	if ev.ErrorKind != httpcheck.ErrStatus || ev.StatusCode != 503 || ev.ErrorText == "" {
		t.Errorf("unreachable event = %+v", ev)
	}
	if out.State.Reachable || out.State.StatusCode != 503 {
		t.Errorf("state = %+v, want unreachable 503", out.State)
	}
	if out.State.LastReachableAt == nil || !out.State.LastReachableAt.Equal(t0) {
		t.Errorf("LastReachableAt = %v, want previous %v", out.State.LastReachableAt, t0)
	}

	// Second failing run: still unreachable, no new event.
	again := Compare("example.com", obs, out.State, true, t0.Add(2*time.Minute), Options{Cooldown: time.Hour})
	if len(again.Events) != 0 {
		t.Fatalf("second unreachable run events = %v, want none", kinds(again.Events))
	}
}

func TestUnreachableThenRecovered(t *testing.T) {
	unreachable := prevDomain()
	unreachable.Reachable = false
	unreachable.StatusCode = 0
	unreachable.LastNotified = map[string]time.Time{
		string(KindUnreachable): t0.Add(-time.Minute), // inside cooldown
	}

	obs := Observation{Records: unreachable.Records, Reachability: okProbe()}
	out := Compare("example.com", obs, unreachable, true, t0, Options{Cooldown: time.Hour})
	// Recovery is never suppressed even inside the cooldown window.
	assertKinds(t, out.Events, KindRecovered)
	if !out.State.Reachable || out.State.StatusCode != 200 {
		t.Errorf("state = %+v, want reachable", out.State)
	}
	if out.State.LastReachableAt == nil || !out.State.LastReachableAt.Equal(t0) {
		t.Errorf("LastReachableAt = %v, want now", out.State.LastReachableAt)
	}
}

func TestCooldownSuppressesRepeatedKind(t *testing.T) {
	prev := prevDomain()
	prev.LastNotified = map[string]time.Time{string(KindDNSChange): t0.Add(-10 * time.Minute)}
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.99"}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	now := t0
	// Within cooldown: suppressed, but the new records are still recorded.
	out := Compare("example.com", obs, prev, true, now, Options{Cooldown: time.Hour})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want suppressed", kinds(out.Events))
	}
	if out.State.Records["A"][0] != "203.0.113.99" {
		t.Errorf("records = %v, want new state recorded despite suppression", out.State.Records["A"])
	}
	if !out.State.LastNotified[string(KindDNSChange)].Equal(t0.Add(-10 * time.Minute)) {
		t.Errorf("LastNotified = %v, want unchanged when suppressed", out.State.LastNotified)
	}

	// After cooldown: delivered again.
	prev.LastNotified[string(KindDNSChange)] = t0.Add(-2 * time.Hour)
	out = Compare("example.com", obs, prev, true, now, Options{Cooldown: time.Hour})
	assertKinds(t, out.Events, KindDNSChange)
}

func TestCooldownDisabled(t *testing.T) {
	prev := prevDomain()
	prev.LastNotified = map[string]time.Time{string(KindDNSChange): t0}
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.99"}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	out := Compare("example.com", obs, prev, true, t0, Options{Cooldown: 0})
	assertKinds(t, out.Events, KindDNSChange)
}

func TestTLSExpiringOnce(t *testing.T) {
	now := t0
	cert := &httpcheck.Certificate{NotAfter: now.Add(5 * 24 * time.Hour), Issuer: "CN=Test CA"}
	obs := Observation{Records: prevDomain().Records, Reachability: okProbe(), Cert: cert}
	opts := Options{Cooldown: 24 * time.Hour, TLSWarnDays: 14}

	out := Compare("example.com", obs, prevDomain(), true, now, opts)
	assertKinds(t, out.Events, KindTLSExpiring)
	ev := out.Events[0]
	if ev.TLSExpiresInDays < 4.99 || ev.TLSExpiresInDays > 5.01 {
		t.Errorf("TLSExpiresInDays = %v, want ~5", ev.TLSExpiresInDays)
	}
	if out.State.TLSCert == nil || !out.State.TLSCert.NotAfter.Equal(cert.NotAfter) {
		t.Errorf("TLSCert state = %+v", out.State.TLSCert)
	}

	// Second run an hour later: still inside the window, suppressed by cooldown.
	next := Compare("example.com", obs, out.State, true, now.Add(time.Hour), opts)
	if len(next.Events) != 0 {
		t.Fatalf("second run events = %v, want suppressed", kinds(next.Events))
	}

	// 25 hours later: cooldown expired, warned again.
	later := Compare("example.com", obs, out.State, true, now.Add(25*time.Hour), opts)
	assertKinds(t, later.Events, KindTLSExpiring)
}

func TestTLSOutsideWindowNoEvent(t *testing.T) {
	cert := &httpcheck.Certificate{NotAfter: t0.Add(60 * 24 * time.Hour), Issuer: "CN=Test CA"}
	obs := Observation{Records: prevDomain().Records, Reachability: okProbe(), Cert: cert}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{Cooldown: time.Hour, TLSWarnDays: 14})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want none outside the warning window", kinds(out.Events))
	}
	if out.State.TLSCert == nil {
		t.Error("TLSCert not recorded")
	}
}

func TestTLSExpired(t *testing.T) {
	cert := &httpcheck.Certificate{NotAfter: t0.Add(-time.Hour), Issuer: "CN=Test CA"}
	obs := Observation{Records: prevDomain().Records, Reachability: okProbe(), Cert: cert}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{Cooldown: time.Hour, TLSWarnDays: 14})
	assertKinds(t, out.Events, KindTLSExpired)
	if out.Events[0].TLSExpiresInDays >= 0 {
		t.Errorf("TLSExpiresInDays = %v, want negative", out.Events[0].TLSExpiresInDays)
	}
}

func TestTLSWarningsDisabled(t *testing.T) {
	cert := &httpcheck.Certificate{NotAfter: t0.Add(-time.Hour)}
	obs := Observation{Records: prevDomain().Records, Reachability: okProbe(), Cert: cert}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{TLSWarnDays: 0})
	if len(out.Events) != 0 {
		t.Fatalf("events = %v, want none with TLS warnings disabled", kinds(out.Events))
	}
}

func TestMultipleEventsInOneRun(t *testing.T) {
	cert := &httpcheck.Certificate{NotAfter: t0.Add(3 * 24 * time.Hour)}
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.99"}, "AAAA": {"2001:db8::1"}},
		Reachability: &httpcheck.Result{Reachable: false, ErrorKind: httpcheck.ErrTimeout, Err: errors.New("timeout")},
		Cert:         cert,
	}
	out := Compare("example.com", obs, prevDomain(), true, t0, Options{Cooldown: time.Hour, TLSWarnDays: 14})
	assertKinds(t, out.Events, KindDNSChange, KindUnreachable, KindTLSExpiring)
	for _, k := range []Kind{KindDNSChange, KindUnreachable, KindTLSExpiring} {
		if _, ok := out.State.LastNotified[string(k)]; !ok {
			t.Errorf("LastNotified missing %s", k)
		}
	}
}

func TestDoesNotMutateInputState(t *testing.T) {
	prev := prevDomain()
	prev.LastNotified = map[string]time.Time{string(KindDNSChange): t0}
	orig := cloneDomainState(prev)
	obs := Observation{
		Records:      map[string][]string{"A": {"203.0.113.99"}, "AAAA": {"2001:db8::1"}},
		Reachability: okProbe(),
	}
	_ = Compare("example.com", obs, prev, true, t0.Add(2*time.Hour), Options{Cooldown: time.Hour})
	if len(prev.Records["A"]) != len(orig.Records["A"]) || prev.Records["A"][0] != orig.Records["A"][0] {
		t.Errorf("prev.Records mutated: %v", prev.Records["A"])
	}
	if !prev.LastNotified[string(KindDNSChange)].Equal(orig.LastNotified[string(KindDNSChange)]) {
		t.Errorf("prev.LastNotified mutated: %v", prev.LastNotified)
	}
}

func TestSetDiff(t *testing.T) {
	added, removed := setDiff([]string{"a", "b"}, []string{"b", "c", "d"})
	if len(added) != 2 || added[0] != "c" || added[1] != "d" {
		t.Errorf("added = %v", added)
	}
	if len(removed) != 1 || removed[0] != "a" {
		t.Errorf("removed = %v", removed)
	}
}
