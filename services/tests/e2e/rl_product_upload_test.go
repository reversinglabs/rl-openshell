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
	"strings"
	"testing"
	"time"
)

func TestAnalyzeHarmlessFixtureLifecycle(t *testing.T) {
	if os.Getenv("OPENSHELL_RL_UPLOAD") != "1" {
		t.Skip("harmless live upload; additionally set OPENSHELL_RL_UPLOAD=1")
	}
	client, ep := productPreflight(t, "analyze", "/api/system-version/")
	token := strings.TrimSpace(string(privateProbeFile(t, ep.TokenFile)))
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("cannot generate owned harmless fixture")
	}
	body := []byte(fmt.Sprintf("OpenShell authorized harmless integration fixture %x\n", nonce))
	sha1sum, sha256sum := sha1.Sum(body), sha256.Sum256(body)
	sha1hex, sha256hex := hex.EncodeToString(sha1sum[:]), hex.EncodeToString(sha256sum[:])
	classificationPath := "/api/samples/v3/" + sha1hex + "/classification/?localonly=1"
	downloadPath := "/api/samples/" + sha1hex + "/download/"
	request := func(method, path, contentType string, data []byte) (int, []byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(ep.URL, "/")+path, bytes.NewReader(data))
		if err != nil {
			return 0, nil, fmt.Errorf("cannot construct owned fixture request")
		}
		req.Header.Set("Authorization", "Token "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("owned fixture transport failed")
		}
		defer res.Body.Close()
		data, err = io.ReadAll(io.LimitReader(res.Body, 65537))
		if err != nil || len(data) > 65536 {
			return res.StatusCode, nil, fmt.Errorf("owned fixture response exceeded its bounded contract")
		}
		return res.StatusCode, data, nil
	}
	absent := func(code int, data []byte) bool {
		var result struct {
			Message   string `json:"message"`
			HashValue string `json:"hash_value"`
		}
		return code == http.StatusOK && json.Unmarshal(data, &result) == nil &&
			result.Message == "Hash not found." && result.HashValue == sha1hex
	}
	code, data, err := request(http.MethodGet, classificationPath, "", nil)
	if err != nil || !absent(code, data) {
		t.Fatal("owned fixture must be absent before submission")
	}
	code, _, err = request(http.MethodGet, downloadPath, "", nil)
	if err != nil || code != http.StatusNotFound {
		t.Fatal("owned fixture raw download must be absent before submission")
	}
	// Keep only an owned digest for recovery if this test process is interrupted.
	record := filepath.Join(filepath.Dir(os.Getenv("OPENSHELL_RL_E2E_CONFIG")), "analyze-owned-"+sha1hex+".json")
	f, err := os.OpenFile(record, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("cannot create private owned-fixture recovery record")
	}
	err = json.NewEncoder(f).Encode(map[string]string{"sha1": sha1hex, "sha256": sha256hex, "purpose": "authorized harmless E2E fixture"})
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatal("cannot save private owned-fixture recovery record")
	}
	// The digest was absent and is derived from this run's random text. Cleanup
	// is registered before the sole POST so an ambiguous reply cannot orphan it.
	submitted, removed := false, false
	deleteAccepted := false
	var cleanupDeadline time.Time
	cleanup := func() bool {
		if !submitted || removed {
			if !submitted {
				_ = os.Remove(record)
			}
			return true
		}
		if cleanupDeadline.IsZero() {
			// Installed Analyze defers orphan-file purging; the source default
			// debounce is 30 minutes. Observe its completion without changing it.
			cleanupDeadline = time.Now().Add(35 * time.Minute)
		}
		for time.Now().Before(cleanupDeadline) {
			if !deleteAccepted {
				code, _, err := request(http.MethodDelete, "/api/samples/"+sha1hex+"/", "", nil)
				if err != nil || (code != 200 && code != 202 && code != 204 && code != 404 && code != 405) {
					t.Errorf("owned fixture deletion failed at HTTP %d", code)
					return false
				}
				if code == http.StatusMethodNotAllowed {
					// Processing refusal is retryable, never deletion evidence.
					time.Sleep(15 * time.Second)
					continue
				}
				if code == 404 {
					t.Error("owned sample absence cannot replace an accepted delete")
					return false
				}
				deleteAccepted = true
			}
			status, result, err := request(http.MethodGet, classificationPath, "", nil)
			if err == nil && absent(status, result) {
				status, _, err = request(http.MethodGet, downloadPath, "", nil)
				if err == nil && status == http.StatusNotFound {
					removed = true
					if err := os.Remove(record); err != nil {
						t.Error("owned sample was deleted but private recovery record cleanup failed")
						return false
					}
					return true
				}
			}
			time.Sleep(15 * time.Second)
		}
		t.Error("owned fixture deletion did not complete within its 35-minute observation bound")
		return false
	}
	t.Cleanup(func() { cleanup() })
	var upload bytes.Buffer
	form := multipart.NewWriter(&upload)
	file, err := form.CreateFormFile("file", "openshell-e2e-"+hex.EncodeToString(nonce[:8])+".txt")
	if err != nil {
		t.Fatal("cannot encode harmless fixture")
	}
	if _, err := file.Write(body); err != nil {
		t.Fatal("cannot encode harmless fixture body")
	}
	if err := form.WriteField("analysis", `{"local_only":true}`); err != nil {
		t.Fatal("cannot encode local-only analysis options")
	}
	if err := form.Close(); err != nil {
		t.Fatal("cannot finalize harmless fixture request")
	}
	submitted = true
	code, data, err = request(http.MethodPost, "/api/submit/file/", form.FormDataContentType(), upload.Bytes())
	var accepted struct {
		Detail struct {
			SHA1 string `json:"sha1"`
		} `json:"detail"`
	}
	if err != nil || code != http.StatusCreated || json.Unmarshal(data, &accepted) != nil || accepted.Detail.SHA1 != sha1hex {
		t.Fatalf("harmless fixture submission failed its status/hash contract at HTTP %d", code)
	}
	t.Log("one harmless fixture accepted for local-only analysis")
	classified := false
	for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); {
		code, data, err = request(http.MethodGet, classificationPath, "", nil)
		if err != nil || code != http.StatusOK {
			t.Fatalf("owned fixture classification failed at HTTP %d", code)
		}
		var result struct {
			SHA1           string `json:"sha1"`
			SHA256         string `json:"sha256"`
			Classification string `json:"classification"`
		}
		if json.Unmarshal(data, &result) == nil && result.SHA1 == sha1hex && result.SHA256 == sha256hex && result.Classification != "" {
			c := strings.ToUpper(result.Classification)
			if c != "UNKNOWN" && c != "GOODWARE" && c != "KNOWN" {
				t.Fatal("harmless text received an unexpected non-clean classification")
			}
			classified = true
			break
		}
		time.Sleep(time.Second)
	}
	if !classified {
		t.Fatal("owned fixture classification did not complete within three minutes")
	}
	code, data, err = request(http.MethodGet, downloadPath, "", nil)
	if err != nil || code != http.StatusOK || !bytes.Equal(data, body) {
		t.Fatal("owned fixture download does not match the submitted bytes")
	}
	if !cleanup() {
		t.Fatal("owned fixture cleanup failed")
	}
	t.Log("local classification, exact-byte download and owned deletion verified")
}
