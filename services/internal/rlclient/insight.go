// Package rlclient holds thin HTTP clients for the ReversingLabs products the
// OpenShell integration calls. Every endpoint below is taken from
// docs.reversinglabs.com (see docs/03-rl-product-apis.md for the source URL
// of each). Nothing here uses an SDK so the binaries stay dependency-free.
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

// Insight is a client for Spectra Detect Insight (documented as File
// Inspection Engine): POST /scan, POST /check-sample/upload,
// GET /check-sample/hash/sha1/{sha1}, GET /status, GET /readyz.
type Insight struct {
	BaseURL string
	HTTP    *http.Client
}

// NewInsight blocks redirects from HTTPS to HTTP unless explicitly permitted.
func NewInsight(baseURL string, timeout time.Duration, allowInsecureTransport ...bool) *Insight {
	allowInsecure := len(allowInsecureTransport) > 0 && allowInsecureTransport[0]
	return &Insight{BaseURL: baseURL, HTTP: &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if !allowInsecure && strings.EqualFold(req.URL.Scheme, "http") {
				for _, previous := range via {
					if strings.EqualFold(previous.URL.Scheme, "https") {
						return errors.New("insight: HTTPS redirect to HTTP requires RL_ALLOW_INSECURE_TRANSPORT=true")
					}
				}
			}
			return nil
		},
	}}
}

// InsightResult is the classification document FIE returns.
type InsightResult struct {
	Classification string   `json:"classification"` // OK | malicious | suspicious (paranoid mode)
	Errors         []string `json:"errors"`
	ThreatDetails  *struct {
		Platform   string `json:"platform"`
		Type       string `json:"type"`
		ThreatName string `json:"threat_name"`
	} `json:"threat_details,omitempty"`
	FileType            string         `json:"file_type,omitempty"`
	AnalysisInformation map[string]any `json:"analysis_information,omitempty"`
	HTTPStatus          int            `json:"-"`
}

var (
	ErrInsightBusy     = errors.New("insight: concurrency limit or load (429)")
	ErrInsightTimeout  = errors.New("insight: analysis exceeded configured time (524)")
	ErrInsightTooLarge = errors.New("insight: file exceeds max upload size (400)")
)

func (c *Insight) do(ctx context.Context, method, path string, body io.Reader, contentType string) (*InsightResult, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const maxResponse = 1 << 20
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	var r InsightResult
	r.HTTPStatus = resp.StatusCode
	switch resp.StatusCode {
	case http.StatusOK:
		if readErr != nil {
			return &r, fmt.Errorf("insight: read response: %w", readErr)
		}
		if len(raw) > maxResponse {
			return &r, errors.New("insight: response exceeds size limit")
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return &r, fmt.Errorf("insight: invalid response: %w", err)
		}
		switch strings.ToLower(r.Classification) {
		case "malicious": // Preserve denial even when decomposition was incomplete.
		case "ok", "suspicious":
			if len(r.Errors) != 0 {
				return &r, errors.New("insight: analysis reported errors")
			}
			if partial, exists := r.AnalysisInformation["partial_unpacking"]; exists && partial != false {
				return &r, errors.New("insight: incomplete or invalid unpacking coverage")
			}
		default:
			return &r, errors.New("insight: missing or unsupported classification")
		}
		return &r, nil
	case http.StatusTooManyRequests:
		return &r, ErrInsightBusy
	case 524:
		return &r, ErrInsightTimeout
	case http.StatusBadRequest:
		return &r, ErrInsightTooLarge
	default:
		return &r, fmt.Errorf("insight: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
}

// LookupSHA1 answers from the local threat database only (no analysis).
func (c *Insight) LookupSHA1(ctx context.Context, sha1 string) (*InsightResult, error) {
	return c.do(ctx, http.MethodGet, "/check-sample/hash/sha1/"+url.PathEscape(sha1), nil, "")
}

// Scan runs Spectra Core static analysis on the body. externalID is echoed
// into FIE logs for correlation (we pass the OpenShell request_id).
func (c *Insight) Scan(ctx context.Context, body []byte, externalID string) (*InsightResult, error) {
	p := "/scan"
	if externalID != "" {
		p += "?external_id=" + url.QueryEscape(externalID)
	}
	return c.do(ctx, http.MethodPost, p, bytes.NewReader(body), "application/octet-stream")
}

// CheckUpload hashes the body server-side and looks it up without analysis.
func (c *Insight) CheckUpload(ctx context.Context, body []byte) (*InsightResult, error) {
	return c.do(ctx, http.MethodPost, "/check-sample/upload", bytes.NewReader(body), "application/octet-stream")
}

// Status returns the raw /status document (version, license, threat data).
func (c *Insight) Status(ctx context.Context) (map[string]any, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/status", nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var m map[string]any
	return m, json.NewDecoder(resp.Body).Decode(&m)
}

// ThreatDataVersion extracts version.threat_data from /status for verdict stamping.
func ThreatDataVersion(status map[string]any) string {
	if v, ok := status["version"].(map[string]any); ok {
		if s, ok := v["threat_data"].(string); ok {
			return s
		}
	}
	return ""
}
