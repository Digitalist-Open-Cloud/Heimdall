package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadMissingIsFirstRun(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "nested", "state.json"))
	st, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Version != SchemaVersion || st.Domains == nil || len(st.Domains) != 0 {
		t.Errorf("State = %+v, want initialized empty state", st)
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir", "state.json")
	store := NewFileStore(path)

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	want := New()
	want.LastChecked = now
	want.Domains["example.com"] = DomainState{
		Records: map[string][]string{
			"A":     {"203.0.113.10", "203.0.113.20"},
			"AAAA":  {"2001:db8::1"},
			"CNAME": {},
		},
		Reachable:       true,
		StatusCode:      200,
		LastReachableAt: &now,
		TLSCert:         &CertState{NotAfter: now.Add(60 * 24 * time.Hour), Issuer: "CN=Test CA"},
		LastNotified:    map[string]time.Time{"dns_change": now},
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Version != SchemaVersion || !got.LastChecked.Equal(now) {
		t.Errorf("header = %d %v", got.Version, got.LastChecked)
	}
	d, ok := got.Domains["example.com"]
	if !ok {
		t.Fatal("domain missing after round trip")
	}
	if d.Records["A"][0] != "203.0.113.10" || d.Records["A"][1] != "203.0.113.20" {
		t.Errorf("A records = %v", d.Records["A"])
	}
	if d.Records["AAAA"][0] != "2001:db8::1" {
		t.Errorf("AAAA records = %v", d.Records["AAAA"])
	}
	if v, ok := d.Records["CNAME"]; !ok || len(v) != 0 {
		t.Errorf("CNAME records = %#v, want empty non-nil slice", v)
	}
	if !d.Reachable || d.StatusCode != 200 || d.LastReachableAt == nil || !d.LastReachableAt.Equal(now) {
		t.Errorf("reachability = %+v", d)
	}
	if d.TLSCert == nil || !d.TLSCert.NotAfter.Equal(now.Add(60*24*time.Hour)) || d.TLSCert.Issuer != "CN=Test CA" {
		t.Errorf("TLSCert = %+v", d.TLSCert)
	}
	if !d.LastNotified["dns_change"].Equal(now) {
		t.Errorf("LastNotified = %v", d.LastNotified)
	}
}

func TestSaveIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store := NewFileStore(path)

	if err := store.Save(New()); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	bad := New()
	bad.Domains["example.com"] = DomainState{Records: map[string][]string{"A": {"203.0.113.10"}}, Reachable: true}
	if err := store.Save(bad); err != nil {
		t.Fatalf("second Save: %v", err)
	}

	// No leftover temp files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Errorf("dir contains %v, want only state.json", names(entries))
	}

	// The file is valid JSON and readable.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded State
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("state is not valid JSON: %v", err)
	}
	if !decoded.Domains["example.com"].Reachable {
		t.Error("decoded state missing reachable=true")
	}
}

func TestLoadCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewFileStore(path).Load()
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Load error = %v, want ErrCorrupt", err)
	}
}

func TestLoadNewerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	raw := `{"version": 99, "domains": {}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewFileStore(path).Load()
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Load error = %v, want ErrCorrupt for newer version", err)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := NewFileStore(path).Load()
	if err != nil || len(st.Domains) != 0 {
		t.Fatalf("Load = %+v, %v, want empty state", st, err)
	}
}

func TestLoadSortsRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	raw := `{"version":1,"domains":{"e.com":{"records":{"A":["203.0.113.20","203.0.113.10"]}}}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := NewFileStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	got := st.Domains["e.com"].Records["A"]
	if got[0] != "203.0.113.10" || got[1] != "203.0.113.20" {
		t.Errorf("records = %v, want sorted", got)
	}
}

func names(entries []os.DirEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name()
	}
	return out
}
