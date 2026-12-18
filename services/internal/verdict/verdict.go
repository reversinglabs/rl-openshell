// Package verdict is the shared verdict model every RL control point reads.
//
// Key: SHA-256 of the artifact (OCI manifest digest for images). SHA-1 is kept
// as a secondary key because Spectra Detect Insight's hash lookup accepts
// sha1 only and Spectra Intelligence feeds are keyed by sha1.
//
// The default store is a JSON file with an in-memory index, enough for a
// pilot. Production deployments swap in Redis or Postgres through the Store
// interface; nothing above this package depends on the backend.
package verdict

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Classification values follow RL naming exactly.
type Classification string

const (
	Malicious  Classification = "malicious"
	Suspicious Classification = "suspicious"
	Known      Classification = "known" // goodware
	Unknown    Classification = "unknown"
)

// Source names the product that produced the verdict.
type Source string

const (
	SourceAssure       Source = "spectra-assure"
	SourceInsight      Source = "spectra-detect-insight"
	SourceDetect       Source = "spectra-detect"
	SourceAnalyze      Source = "spectra-analyze"
	SourceIntelligence Source = "spectra-intelligence"
)

type Verdict struct {
	SHA256          string         `json:"sha256"`
	SHA1            string         `json:"sha1,omitempty"`
	Classification  Classification `json:"classification"`
	ThreatName      string         `json:"threat_name,omitempty"`
	Source          Source         `json:"source"`
	PolicyVersion   string         `json:"policy_version,omitempty"`   // Spectra Assure policy / rl-level
	ThreatDBVersion string         `json:"threatdb_version,omitempty"` // Insight threat_data version
	AssurePass      *bool          `json:"assure_pass,omitempty"`      // nil when not from Assure
	ArtifactKind    string         `json:"artifact_kind,omitempty"`    // image|skill|package|model|dataset|body
	Reference       string         `json:"reference,omitempty"`        // purl, image ref, URL
	ReportURI       string         `json:"report_uri,omitempty"`       // SAFE report / Analyze sample URL
	ObservedAt      time.Time      `json:"observed_at"`
	Revoked         bool           `json:"revoked,omitempty"`
	RevokedReason   string         `json:"revoked_reason,omitempty"`
}

// Approved reports whether the verdict allows admission.
func (v *Verdict) Approved() bool {
	if v == nil || v.Revoked {
		return false
	}
	if v.AssurePass != nil {
		return *v.AssurePass && v.Classification != Malicious && v.Classification != Suspicious
	}
	return v.Classification == Known
}

var ErrNotFound = errors.New("verdict not found")

type Store interface {
	Get(sha256 string) (*Verdict, error)
	GetBySHA1(sha1 string) (*Verdict, error)
	Put(v *Verdict) error
	Revoke(sha256, reason string) error
	All() []*Verdict
}

// FileStore is a small JSON-backed store (one file, rewritten on change).
type FileStore struct {
	path  string
	mu    sync.RWMutex
	by256 map[string]*Verdict
	by1   map[string]string
}

func OpenFile(path string) (*FileStore, error) {
	s := &FileStore{path: path, by256: map[string]*Verdict{}, by1: map[string]string{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	var list []*Verdict
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, v := range list {
		s.index(v)
	}
	return s, nil
}

func (s *FileStore) index(v *Verdict) {
	v.SHA256 = strings.ToLower(v.SHA256)
	v.SHA1 = strings.ToLower(v.SHA1)
	s.by256[v.SHA256] = v
	if v.SHA1 != "" {
		s.by1[v.SHA1] = v.SHA256
	}
}

func (s *FileStore) flush() error {
	list := make([]*Verdict, 0, len(s.by256))
	for _, v := range s.by256 {
		list = append(list, v)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *FileStore) Get(sha256 string) (*Verdict, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.by256[strings.ToLower(sha256)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *v
	return &cp, nil
}

func (s *FileStore) GetBySHA1(sha1 string) (*Verdict, error) {
	s.mu.RLock()
	k, ok := s.by1[strings.ToLower(sha1)]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return s.Get(k)
}

func (s *FileStore) Put(v *Verdict) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.ObservedAt.IsZero() {
		v.ObservedAt = time.Now().UTC()
	}
	cp := *v
	s.index(&cp)
	return s.flush()
}

func (s *FileStore) Revoke(sha256, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.by256[strings.ToLower(sha256)]
	if !ok {
		return ErrNotFound
	}
	v.Revoked, v.RevokedReason = true, reason
	return s.flush()
}

func (s *FileStore) All() []*Verdict {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Verdict, 0, len(s.by256))
	for _, v := range s.by256 {
		cp := *v
		out = append(out, &cp)
	}
	return out
}
