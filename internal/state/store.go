// Package state persists what Heimdall last saw for each domain.
//
// The store is behind a small interface so the runner does not care where the
// state lives. FileStore is the Kubernetes PVC deployment: a single JSON file
// mounted from a PersistentVolumeClaim.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Store reads and writes the last-known state.
type Store interface {
	// Load returns the stored state. A missing state is not an error: callers
	// get an empty State and nil error and treat the run as a baseline.
	Load() (State, error)
	// Save replaces the stored state.
	Save(State) error
}

// SchemaVersion is bumped when the on-disk format changes incompatibly.
const SchemaVersion = 1

// State is everything Heimdall remembers between runs.
type State struct {
	Version     int                    `json:"version"`
	LastChecked time.Time              `json:"last_checked"`
	Domains     map[string]DomainState `json:"domains"`
}

// DomainState is what was last observed for one domain.
type DomainState struct {
	// Records maps record type (A, AAAA, CNAME) to the normalized, sorted
	// values last seen. A nil result (lookup failed, NXDOMAIN) is never
	// stored: the previous good record set is kept until a lookup succeeds.
	Records map[string][]string `json:"records"`
	// Reachable is the last successful probe outcome.
	Reachable bool `json:"reachable"`
	// StatusCode is the HTTP status of the last probe.
	StatusCode int `json:"status_code,omitempty"`
	// LastReachableAt is when the URL was last seen reachable.
	LastReachableAt *time.Time `json:"last_reachable_at,omitempty"`
	// TLSCert is the last certificate seen on an HTTPS endpoint.
	TLSCert *CertState `json:"tls_cert,omitempty"`
	// LastNotified records when an alert of each kind was last sent for this
	// domain, keyed by the alert kind. Used for cooldown suppression.
	LastNotified map[string]time.Time `json:"last_notified,omitempty"`
}

// CertState is the certificate information worth persisting.
type CertState struct {
	NotAfter time.Time `json:"not_after"`
	Issuer   string    `json:"issuer,omitempty"`
}

// New returns an empty, initialized State.
func New() State {
	return State{Version: SchemaVersion, Domains: make(map[string]DomainState)}
}

// Errors from the store. Load never returns ErrNotExist: a missing state is a
// first run, not a failure.
var (
	ErrCorrupt = errors.New("state file is corrupt")
	ErrSave    = errors.New("save state")
)

// FileStore keeps the state in a single JSON file. Saves are atomic: the
// content is written to a temporary file in the same directory and renamed
// over the destination, so a pod killed mid-write never leaves a truncated
// state file behind.
type FileStore struct {
	path string
}

// NewFileStore returns a FileStore rooted at path.
func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

// Path returns the state file location.
func (s *FileStore) Path() string { return s.path }

// Load reads the state file. A missing file is a first run: an empty State
// and a nil error are returned.
func (s *FileStore) Load() (State, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return State{}, fmt.Errorf("read state %s: %w", s.path, err)
	}
	if len(raw) == 0 {
		return New(), nil
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("%w: %s: %v", ErrCorrupt, s.path, err)
	}
	if st.Version == 0 {
		st.Version = SchemaVersion
	}
	if st.Version > SchemaVersion {
		return State{}, fmt.Errorf("%w: %s: version %d is newer than supported version %d", ErrCorrupt, s.path, st.Version, SchemaVersion)
	}
	if st.Domains == nil {
		st.Domains = make(map[string]DomainState)
	}
	for name, ds := range st.Domains {
		if ds.Records == nil {
			ds.Records = make(map[string][]string)
		}
		for rt, recs := range ds.Records {
			sort.Strings(recs)
			ds.Records[rt] = recs
		}
		st.Domains[name] = ds
	}
	return st, nil
}

// Save writes st atomically. The parent directory is created if missing.
func (s *FileStore) Save(st State) error {
	if st.Version == 0 {
		st.Version = SchemaVersion
	}
	if st.Domains == nil {
		st.Domains = make(map[string]DomainState)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("%w: create %s: %v", ErrSave, dir, err)
	}

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: encode: %v", ErrSave, err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".state-*.json")
	if err != nil {
		return fmt.Errorf("%w: temp file in %s: %v", ErrSave, dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("%w: write: %v", ErrSave, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("%w: sync: %v", ErrSave, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: close: %v", ErrSave, err)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: chmod: %v", ErrSave, err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: rename: %v", ErrSave, err)
	}
	// Best effort: persist the directory entry so a power loss cannot leave
	// the old name behind after the rename.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
