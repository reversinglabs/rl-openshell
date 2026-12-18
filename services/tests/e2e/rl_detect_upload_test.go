package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestDetectHarmlessFixtureLifecycle(t *testing.T) {
	if os.Getenv("OPENSHELL_RL_UPLOAD") != "1" {
		t.Skip("harmless live upload; additionally set OPENSHELL_RL_UPLOAD=1")
	}
	client, ep := productPreflight(t, "detect", "/api/status/v1/readiness")
	// The installed test Worker permits unauthenticated Usage API access. This
	// test does not claim token enforcement; supply a scoped token when required.
	token := ""
	if ep.TokenFile != "" {
		token = strings.TrimSpace(string(privateProbeFile(t, ep.TokenFile)))
		if token == "" || strings.ContainsAny(token, "\r\n") {
			t.Fatal("Detect private token is invalid")
		}
	}
	var nonce [32]byte
	if path := os.Getenv("OPENSHELL_RL_DETECT_FIXTURE_NONCE_FILE"); path != "" {
		seed := privateProbeFile(t, path)
		if len(seed) != len(nonce) {
			t.Fatal("private Detect fixture nonce must contain exactly 32 bytes")
		}
		copy(nonce[:], seed)
	} else if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("cannot generate owned harmless Detect fixture")
	}
	run := hex.EncodeToString(nonce[:])
	body := []byte("OpenShell authorized harmless Detect fixture " + run + "\n")
	h1, h256 := sha1.Sum(body), sha256.Sum256(body)
	sha1hex, sha256hex := hex.EncodeToString(h1[:]), hex.EncodeToString(h256[:])
	record := filepath.Join(filepath.Dir(os.Getenv("OPENSHELL_RL_E2E_CONFIG")), "detect-owned-"+run+".json")
	recovery := map[string]string{"source_tag": run, "sha1": sha1hex, "sha256": sha256hex}
	f, err := os.OpenFile(record, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("cannot create private Detect recovery record")
	}
	err = json.NewEncoder(f).Encode(recovery)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatal("cannot save private Detect recovery record")
	}
	ownedID, attempted, removed := "", false, false
	request := func(method, path, contentType string, body []byte) (int, []byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(ep.URL, "/")+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, fmt.Errorf("cannot construct Detect fixture request")
		}
		if token != "" {
			req.Header.Set("Authorization", "Token "+token)
		}
		req.Header.Set("X-TiScale-Token", run)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		bounded := *client
		bounded.Timeout = 2 * time.Minute
		res, err := bounded.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("Detect fixture transport failed")
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 1048577))
		if err != nil || len(data) > 1048576 {
			return res.StatusCode, nil, fmt.Errorf("Detect response exceeded its bounded contract")
		}
		return res.StatusCode, data, nil
	}
	cleanup := func() bool {
		if removed {
			return true
		}
		if !attempted {
			_ = os.Remove(record)
			return true
		}
		if ownedID == "" {
			t.Error("Detect reply did not establish owned task identity; private recovery record retained")
			return false
		}
		path := "/api/tiscale/v1/task/" + ownedID
		code, _, err := request(http.MethodDelete, path, "", nil)
		if err != nil || (code != 200 && code != 204) {
			t.Errorf("owned Detect task deletion failed at HTTP %d", code)
			return false
		}
		code, _, err = request(http.MethodGet, path, "", nil)
		if err != nil || code != http.StatusNotFound {
			t.Errorf("owned Detect task still accessible after deletion at HTTP %d", code)
			return false
		}
		removed = true
		if err := os.Remove(record); err != nil {
			t.Error("Detect task deleted but private recovery record cleanup failed")
			return false
		}
		return true
	}
	t.Cleanup(func() { cleanup() })
	var upload bytes.Buffer
	form := multipart.NewWriter(&upload)
	part, err := form.CreateFormFile("file", "openshell-detect-"+run[:16]+".txt")
	if err != nil {
		t.Fatal("cannot encode Detect fixture")
	}
	if _, err := part.Write(body); err != nil {
		t.Fatal("cannot encode Detect fixture body")
	}
	custom, _ := json.Marshal(map[string]string{"source_tag": run, "integrity_check_hash": sha1hex})
	if form.WriteField("custom_data", string(custom)) != nil ||
		form.WriteField("user_data", `{"deep_cloud_analysis":{"skip_av_scan":true,"skip_wait_for_av_results":true,"rescan_enabled":false}}`) != nil || form.Close() != nil {
		t.Fatal("cannot finalize Detect fixture options")
	}
	attempted = true
	code, data, err := request(http.MethodPost, "/api/tiscale/v1/upload/sync?report_type=medium&view=flat", form.FormDataContentType(), upload.Bytes())
	var report struct {
		TaskID     json.RawMessage `json:"task_id"`
		Processed  json.RawMessage `json:"processed"`
		CustomData struct {
			SourceTag string `json:"source_tag"`
		} `json:"custom_data"`
		TCReport []struct {
			SHA1           string `json:"info_file_hashes_sha1"`
			SHA256         string `json:"info_file_hashes_sha256"`
			Classification *int   `json:"classification_classification"`
		} `json:"tc_report"`
	}
	if err != nil || code != http.StatusOK || json.Unmarshal(data, &report) != nil || len(report.TCReport) == 0 {
		t.Fatalf("Detect harmless fixture scan failed at HTTP %d; private recovery record retained", code)
	}
	if report.CustomData.SourceTag != run {
		t.Fatal("Detect task response does not carry the unique owned source tag")
	}
	if json.Unmarshal(report.TaskID, &ownedID) != nil {
		var number json.Number
		if json.Unmarshal(report.TaskID, &number) == nil {
			ownedID = number.String()
		}
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`).MatchString(ownedID) {
		ownedID = ""
		t.Fatal("Detect did not return a safe owned task identifier")
	}
	recovery["task_id"] = ownedID
	updated, _ := json.Marshal(recovery)
	if os.WriteFile(record, updated, 0600) != nil {
		t.Fatal("cannot update private Detect recovery record")
	}
	root := report.TCReport[0]
	if !strings.EqualFold(root.SHA1, sha1hex) || !strings.EqualFold(root.SHA256, sha256hex) {
		t.Fatal("Detect flat root report hashes do not match the owned fixture")
	}
	if len(report.Processed) == 0 || bytes.Equal(report.Processed, []byte("null")) || bytes.Equal(report.Processed, []byte("false")) ||
		root.Classification == nil || (*root.Classification != 0 && *root.Classification != 1) {
		t.Fatal("Detect did not return a completed non-malicious harmless-fixture result")
	}
	if !cleanup() {
		t.Fatal("Detect owned task cleanup failed")
	}
	t.Log("Detect scan, exact root hashes and owned task deletion verified")
}
