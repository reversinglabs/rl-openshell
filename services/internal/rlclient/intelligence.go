package rlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Intelligence is a client for Spectra Intelligence (data.reversinglabs.com,
// HTTP Basic auth). Endpoints used:
//
//	TCA-0101 file reputation:   GET  /api/databrowser/malware_presence/query/{hash_type}/{hash}
//	                            POST /api/databrowser/malware_presence/bulk_query/json   (<=100 hashes)
//	TCA-0407 network reputation: POST /api/networking/reputation/v1/query/json             (<=100 locations, private=true)
//	TCF-0111 malware presence change events: GET /api/feed/mwp_change_events/v1/query/{timestamp}/{t}
//	TCA-0206 data change subscription:       POST /api/subscription/data_change/v1/bulk_query/subscribe/json
//	                                          GET  /api/feed/data_change/v3/query/{timestamp}/{t}
type Intelligence struct {
	BaseURL  string // https://data.reversinglabs.com
	Username string
	Password string
	HTTP     *http.Client
}

var (
	errIntelligenceInsecureRedirect = errors.New("spectra intelligence: HTTPS redirect to HTTP requires RL_ALLOW_INSECURE_TRANSPORT=true")
	errIntelligenceRedirectLimit    = errors.New("stopped after 10 redirects")
)

// intelligenceRequestError keeps causes inspectable without displaying untrusted URL text.
type intelligenceRequestError struct{ cause error }

func (e *intelligenceRequestError) Error() string {
	if errors.Is(e.cause, errIntelligenceInsecureRedirect) {
		return errIntelligenceInsecureRedirect.Error()
	}
	if errors.Is(e.cause, errIntelligenceRedirectLimit) {
		return errIntelligenceRedirectLimit.Error()
	}
	return "spectra intelligence: request failed"
}

func (e *intelligenceRequestError) Unwrap() error { return e.cause }

func (e *intelligenceRequestError) Timeout() bool {
	var cause interface{ Timeout() bool }
	return errors.As(e.cause, &cause) && cause.Timeout()
}

func (e *intelligenceRequestError) Temporary() bool {
	var cause interface{ Temporary() bool }
	return errors.As(e.cause, &cause) && cause.Temporary()
}

// NewIntelligence blocks redirects from HTTPS to HTTP unless explicitly permitted.
func NewIntelligence(user, pass string, allowInsecureTransport ...bool) *Intelligence {
	allowInsecure := len(allowInsecureTransport) > 0 && allowInsecureTransport[0]
	return &Intelligence{BaseURL: "https://data.reversinglabs.com", Username: user, Password: pass,
		HTTP: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errIntelligenceRedirectLimit
			}
			if !allowInsecure && strings.EqualFold(req.URL.Scheme, "http") {
				for _, previous := range via {
					if strings.EqualFold(previous.URL.Scheme, "https") {
						return errIntelligenceInsecureRedirect
					}
				}
			}
			return nil
		}}}
}

func (c *Intelligence) req(ctx context.Context, method, path string, body []byte, ct string) ([]byte, int, error) {
	r, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	r.SetBasicAuth(c.Username, c.Password)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	resp, err := c.HTTP.Do(r)
	if err != nil {
		// Client.Do may include raw Location secrets in URL or its nested parse error.
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			redacted := *requestErr
			redacted.URL = "[redacted]"
			redacted.Err = &intelligenceRequestError{cause: requestErr.Err}
			err = &redacted
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode == http.StatusTooManyRequests {
		return b, resp.StatusCode, fmt.Errorf("spectra intelligence: rate limit or quota (429)")
	}
	if resp.StatusCode/100 != 2 {
		return b, resp.StatusCode, fmt.Errorf("spectra intelligence: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, resp.StatusCode, nil
}

// FileReputation is one TCA-0101 malware_presence entry.
type FileReputation struct {
	Status      string `json:"status"` // MALICIOUS | SUSPICIOUS | KNOWN | UNKNOWN
	ThreatName  string `json:"threat_name"`
	ThreatLevel int    `json:"threat_level"`
	TrustFactor int    `json:"trust_factor"`
	QueryHash   struct {
		SHA1   string `json:"sha1"`
		SHA256 string `json:"sha256"`
		MD5    string `json:"md5"`
	} `json:"query_hash"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
	MD5    string `json:"md5"`
}

// FileReputationBulk queries up to 100 hashes of one type (sha1|sha256|md5).
func (c *Intelligence) FileReputationBulk(ctx context.Context, hashType string, hashes []string) ([]FileReputation, error) {
	if len(hashes) == 0 {
		return nil, nil
	}
	if len(hashes) > 100 {
		return nil, fmt.Errorf("tca-0101 bulk: max 100 hashes per request")
	}
	body, _ := json.Marshal(map[string]any{"rl": map[string]any{"query": map[string]any{
		"hash_type": hashType, "hashes": hashes}}})
	b, _, err := c.req(ctx, http.MethodPost,
		"/api/databrowser/malware_presence/bulk_query/json?extended=true&show_hashes=true",
		body, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	var out struct {
		RL struct {
			Entries       []FileReputation `json:"entries"`
			InvalidHashes []string         `json:"invalid_hashes"`
		} `json:"rl"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out.RL.Entries, nil
}

// NetworkReputation is one TCA-0407 entry. Classification is lowercase.
type NetworkReputation struct {
	Type                     string `json:"type"`
	RequestedNetworkLocation string `json:"requested_network_location"`
	Classification           string `json:"classification"` // malicious | suspicious | known | unknown
	Reason                   string `json:"reason"`
	ThreatLevel              int    `json:"threat_level"`
	ThreatName               string `json:"threat_name"`
	AssociatedMalware        bool   `json:"associated_malware"`
}

// NetworkReputationQuery looks up hosts, IPs or URLs. private=true keeps the
// locations out of shared feeds (always set here).
func (c *Intelligence) NetworkReputationQuery(ctx context.Context, locations []string) ([]NetworkReputation, error) {
	if len(locations) == 0 {
		return nil, nil
	}
	if len(locations) > 100 {
		return nil, fmt.Errorf("tca-0407: max 100 locations per request")
	}
	locs := make([]map[string]string, 0, len(locations))
	for _, l := range locations {
		locs = append(locs, map[string]string{"network_location": l})
	}
	body, _ := json.Marshal(map[string]any{"rl": map[string]any{"query": map[string]any{
		"network_locations": locs, "response_format": "json", "private": true}}})
	b, _, err := c.req(ctx, http.MethodPost, "/api/networking/reputation/v1/query/json", body, "application/json")
	if err != nil {
		return nil, err
	}
	var out struct {
		RL struct {
			Entries []NetworkReputation `json:"entries"`
		} `json:"rl"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out.RL.Entries, nil
}

// ChangeEvent is one TCF-0111 malware presence change event.
type ChangeEvent struct {
	SHA1           string `json:"sha1"`
	SHA256         string `json:"sha256"`
	MD5            string `json:"md5"`
	EventType      string `json:"event_type"` // NEW_MALICIOUS | FP | THREAT_NAME_CHANGE
	Classification string `json:"classification"`
	ThreatName     string `json:"threat_name"`
	RecordOn       string `json:"record_on"`
}

// MWPChangeEvents pulls reclassification events since a unix timestamp.
// Returns events and the last_timestamp to continue from (+1).
func (c *Intelligence) MWPChangeEvents(ctx context.Context, since int64) ([]ChangeEvent, int64, error) {
	b, _, err := c.req(ctx, http.MethodGet,
		fmt.Sprintf("/api/feed/mwp_change_events/v1/query/timestamp/%d?format=json&limit=1000", since), nil, "")
	if err != nil {
		return nil, since, err
	}
	// Feed envelopes vary slightly between TCF endpoints; parse defensively.
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, since, err
	}
	rl, _ := out["rl"].(map[string]any)
	var feed map[string]any
	for _, v := range rl {
		if m, ok := v.(map[string]any); ok {
			if _, ok := m["entries"]; ok {
				feed = m
				break
			}
		}
	}
	if feed == nil {
		return nil, since, nil
	}
	raw, _ := json.Marshal(feed["entries"])
	var events []ChangeEvent
	_ = json.Unmarshal(raw, &events)
	last := since
	if f, ok := feed["last_timestamp"].(float64); ok {
		last = int64(f)
	}
	return events, last, nil
}

// SubscribeDataChange registers sha1 hashes for TCA-0206 alerts (<=100 per call).
func (c *Intelligence) SubscribeDataChange(ctx context.Context, sha1s []string) error {
	if len(sha1s) == 0 {
		return nil
	}
	body, _ := json.Marshal(map[string]any{"rl": map[string]any{"query": map[string]any{
		"hash_type": "sha1", "hashes": sha1s}}})
	_, _, err := c.req(ctx, http.MethodPost, "/api/subscription/data_change/v1/bulk_query/subscribe/json", body, "application/octet-stream")
	return err
}

// DataChangeEvent is one TCA-0206 feed entry.
type DataChangeEvent struct {
	SHA1            string   `json:"sha1"`
	SHA256          string   `json:"sha256"`
	MD5             string   `json:"md5"`
	RecordOn        string   `json:"record_on"`
	UpdatedSections []string `json:"updated_sections"` // malware_presence | xref | sample_available | ...
}

// DataChangeFeed pulls TCA-0206 events for subscribed hashes since a unix timestamp.
func (c *Intelligence) DataChangeFeed(ctx context.Context, since int64) ([]DataChangeEvent, int64, error) {
	b, _, err := c.req(ctx, http.MethodGet,
		fmt.Sprintf("/api/feed/data_change/v3/query/timestamp/%d?events=malware_presence&format=json&limit=1000", since), nil, "")
	if err != nil {
		return nil, since, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, since, err
	}
	rl, _ := out["rl"].(map[string]any)
	var feed map[string]any
	for _, v := range rl {
		if m, ok := v.(map[string]any); ok {
			if _, ok := m["entries"]; ok {
				feed = m
				break
			}
		}
	}
	if feed == nil {
		return nil, since, nil
	}
	raw, _ := json.Marshal(feed["entries"])
	var events []DataChangeEvent
	_ = json.Unmarshal(raw, &events)
	last := since
	if f, ok := feed["last_timestamp"].(float64); ok {
		last = int64(f)
	}
	return events, last, nil
}
