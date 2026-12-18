package e2e

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/reversinglabs/rl-openshell/internal/rlclient"
)

// TestLocalRLProductPOC verifies client HTTP contracts against synthetic product
// fixtures. It does not exercise a gateway, middleware, or a real RL product.
func TestLocalRLProductPOC(t *testing.T) {
	fixture := []byte("harmless local RL integration POC\n")
	sum := sha1.Sum(fixture)
	hash := hex.EncodeToString(sum[:])
	var submitted, classified, detected bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token synthetic-token" {
			t.Error("missing synthetic product authorization")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/api/submit/file/" || r.URL.Path == "/api/tiscale/v1/upload/sync"):
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("parse upload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer r.MultipartForm.RemoveAll()
			file, header, err := r.FormFile("file")
			if err != nil {
				t.Errorf("uploaded file: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer file.Close()
			body, err := io.ReadAll(file)
			if err != nil || !bytes.Equal(body, fixture) || header.Filename != "poc.txt" {
				t.Errorf("unexpected uploaded fixture: name=%q read_error=%v", header.Filename, err)
			}
			if r.URL.Path == "/api/submit/file/" {
				submitted = true
				if r.FormValue("analysis") != `{"cloud": false}` || r.FormValue("tags") != "local-poc" {
					t.Error("Analyze submission must disable cloud analysis and retain tags")
				}
				fmt.Fprintf(w, `{"detail":{"sha1":%q}}`, hash)
				return
			}
			detected = true
			if r.URL.Query().Get("report_type") != "large" || r.URL.Query().Get("view") != "flat" {
				t.Error("Detect upload must request the complete flat report")
			}
			io.WriteString(w, `{"tc_report":[{"classification":{"classification":1}},{"classification":{"classification":3}}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/samples/v3/"+hash+"/classification/":
			classified = true
			if !submitted || r.URL.Query().Get("localonly") != "1" {
				t.Error("classification must follow upload and use local evidence")
			}
			fmt.Fprintf(w, `{"sha1":%q,"classification":"GOODWARE","riskscore":0}`, hash)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	analyze := rlclient.NewAnalyze(server.URL, "synthetic-token")
	gotHash, err := analyze.Submit(ctx, "poc.txt", bytes.NewReader(fixture), "local-poc", "synthetic fixture")
	if err != nil || gotHash != hash {
		t.Fatalf("Analyze submission: hash=%q error=%v", gotHash, err)
	}
	classification, err := analyze.Classification(ctx, gotHash, true)
	if err != nil {
		t.Fatalf("Analyze classification: %v", err)
	}
	if classification.SHA1 != hash || classification.Classification != "GOODWARE" {
		t.Fatalf("unexpected Analyze classification: %+v", classification)
	}
	detect := rlclient.NewDetect(server.URL, "synthetic-token")
	report, err := detect.UploadSync(ctx, "poc.txt", bytes.NewReader(fixture), "large", "flat")
	if err != nil {
		t.Fatalf("Detect report: %v", err)
	}
	if got := report.WorstClassification(); got != "malicious" {
		t.Fatalf("nested Detect finding: got %q, want malicious", got)
	}
	if !submitted || !classified || !detected {
		t.Fatalf("missing product requests: submit=%t classify=%t detect=%t", submitted, classified, detected)
	}
}

func TestLocalRLProductPOCUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, `{"message":"synthetic outage"}`)
	}))
	defer server.Close()
	client := rlclient.NewAnalyze(server.URL, "synthetic-token")
	hash, err := client.Submit(context.Background(), "poc.txt", strings.NewReader("harmless"), "", "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") || hash != "" {
		t.Fatalf("product outage must return an error without a hash: hash=%q error=%v", hash, err)
	}
}
