package rlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"time"
)

// Detect is a client for the Spectra Detect Worker Usage API
// (https://{worker}/api/tiscale/v1). The integration uses it for the deep
// decomposition path on files that exceed what Insight should carry inline
// (dataset archives, quarantined packages, container images via
// /submit-container-image) and for the dataset admission profile.
//
// Auth: "Authorization: Token <token>".
type Detect struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func NewDetect(baseURL, token string) *Detect {
	return &Detect{BaseURL: baseURL, Token: token, HTTP: &http.Client{Timeout: 5 * time.Minute}}
}

// DetectReport is the subset of the task report we act on
// (tc_report[].classification.classification: 0 none, 1 goodware, 2 suspicious, 3 malicious).
type DetectReport struct {
	TaskID    any `json:"task_id"`
	Processed any `json:"processed"`
	TCReport  []struct {
		Info struct {
			File struct {
				FileType    string           `json:"file_type"`
				FileSubtype string           `json:"file_subtype"`
				FileName    string           `json:"file_name"`
				FilePath    string           `json:"file_path"`
				Size        int64            `json:"size"`
				Hashes      []map[string]any `json:"hashes"`
			} `json:"file"`
		} `json:"info"`
		Classification struct {
			Classification int  `json:"classification"`
			Factor         int  `json:"factor"`
			Propagated     bool `json:"propagated"`
			ScanResults    []struct {
				Name   string `json:"name"`
				Result string `json:"result"`
			} `json:"scan_results"`
		} `json:"classification"`
	} `json:"tc_report"`
}

// UploadSync submits a file to POST /upload/sync and returns the report
// (default report_type medium; "large" with view "flat" lists every extracted member).
func (c *Detect) UploadSync(ctx context.Context, name string, data io.Reader, reportType, view string) (*DetectReport, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(fw, data); err != nil {
		return nil, err
	}
	_ = mw.Close()
	u := c.BaseURL + "/api/tiscale/v1/upload/sync"
	if reportType != "" {
		u += "?report_type=" + reportType
		if view != "" {
			u += "&view=" + view
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Token "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("spectra detect: HTTP %d: %s", resp.StatusCode, b)
	}
	var r DetectReport
	return &r, json.NewDecoder(resp.Body).Decode(&r)
}

// SubmitContainerImage asks a Worker to pull and analyze an OCI image
// (POST /submit-container-image). Returns the task_url to poll.
func (c *Detect) SubmitContainerImage(ctx context.Context, image, platform string) (string, error) {
	body, _ := json.Marshal(map[string]string{"image": image, "image_platform": platform})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/tiscale/v1/submit-container-image", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Token "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		TaskURL string `json:"task_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.TaskURL, nil
}

// WorstClassification folds a Detect report into the RL classification word.
func (r *DetectReport) WorstClassification() string {
	worst := 0
	for _, e := range r.TCReport {
		if e.Classification.Classification > worst {
			worst = e.Classification.Classification
		}
	}
	switch worst {
	case 3:
		return "malicious"
	case 2:
		return "suspicious"
	case 1:
		return "known"
	default:
		return "unknown"
	}
}

// Analyze is a client for Spectra Analyze (A1000). Used by the enrichment
// service to hand denied or unknown samples to analysts:
// POST /api/submit/file/ then GET /api/samples/v3/{hash}/classification/.
type Analyze struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func NewAnalyze(baseURL, token string) *Analyze {
	return &Analyze{BaseURL: baseURL, Token: token, HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

// Submit uploads a sample with tags and a comment; returns the sample sha1.
func (c *Analyze) Submit(ctx context.Context, filename string, data io.Reader, tags, comment string) (string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", filename)
	if _, err := io.Copy(fw, data); err != nil {
		return "", err
	}
	_ = mw.WriteField("tags", tags)
	_ = mw.WriteField("comment", comment)
	_ = mw.WriteField("analysis", `{"cloud": false}`)
	_ = mw.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/submit/file/", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Token "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Detail struct {
			SHA1 string `json:"sha1"`
		} `json:"detail"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("spectra analyze: HTTP %d: %s", resp.StatusCode, out.Message)
	}
	return out.Detail.SHA1, nil
}

// AnalyzeClassification is GET /api/samples/v3/{hash}/classification/.
type AnalyzeClassification struct {
	SHA1                 string  `json:"sha1"`
	SHA256               string  `json:"sha256"`
	Classification       string  `json:"classification"` // MALICIOUS | SUSPICIOUS | GOODWARE | UNKNOWN
	RiskScore            float64 `json:"riskscore"`
	ClassificationResult string  `json:"classification_result"`
	ClassificationReason string  `json:"classification_reason"`
}

func (c *Analyze) Classification(ctx context.Context, hash string, localOnly bool) (*AnalyzeClassification, error) {
	u := c.BaseURL + "/api/samples/v3/" + hash + "/classification/"
	if localOnly {
		u += "?localonly=1"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Token "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("spectra analyze: HTTP %d", resp.StatusCode)
	}
	var out AnalyzeClassification
	return &out, json.NewDecoder(resp.Body).Decode(&out)
}
