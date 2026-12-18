package admission

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
)

func objectTestBinding(body string) objectBinding {
	return objectBinding{ObjectID: "object-1", Version: "version-1", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))), Size: int64(len(body))}
}

func TestObjectMatching(t *testing.T) {
	for _, body := range []string{"harmless fixture", ""} {
		t.Run(fmt.Sprintf("size_%d", len(body)), func(t *testing.T) {
			binding := objectTestBinding(body)
			if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, strings.NewReader(body)); err != nil {
				t.Fatalf("matching bytes rejected: %v", err)
			}
		})
	}
}

func TestObjectRejectsMismatch(t *testing.T) {
	for _, tc := range []struct{ name, id, version, body string }{
		{"same_size_substitution", "object-1", "version-1", "other"},
		{"wrong_id", "object-2", "version-1", "hello"},
		{"wrong_version", "object-1", "version-2", "hello"},
		{"empty_observed_id", "", "version-1", "hello"},
		{"empty_observed_version", "object-1", "", "hello"},
		{"truncated", "object-1", "version-1", "hell"},
		{"extra_byte", "object-1", "version-1", "hello!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyObjectBytes(objectTestBinding("hello"), tc.id, tc.version, strings.NewReader(tc.body)); err == nil {
				t.Fatal("mismatch accepted")
			}
		})
	}
}

func TestObjectRejectsMalformedBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*objectBinding)
	}{
		{"empty_id", func(b *objectBinding) { b.ObjectID = "" }},
		{"empty_version", func(b *objectBinding) { b.Version = "" }},
		{"negative_size", func(b *objectBinding) { b.Size = -1 }},
		{"empty_digest", func(b *objectBinding) { b.Digest = "" }},
		{"wrong_algorithm", func(b *objectBinding) { b.Digest = "sha512:" + b.Digest[7:] }},
		{"uppercase_digest", func(b *objectBinding) { b.Digest = strings.ToUpper(b.Digest) }},
		{"uppercase_hex", func(b *objectBinding) { b.Digest = "sha256:" + strings.ToUpper(b.Digest[7:]) }},
		{"short_digest", func(b *objectBinding) { b.Digest = b.Digest[:70] }},
		{"long_digest", func(b *objectBinding) { b.Digest += "0" }},
		{"non_hex_digest", func(b *objectBinding) { b.Digest = "sha256:" + strings.Repeat("g", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := objectTestBinding("hello")
			tc.mutate(&binding)
			if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, strings.NewReader("hello")); err == nil {
				t.Fatal("malformed binding accepted")
			}
		})
	}
}

type objectErrorReader struct {
	body       string
	err        error
	maxRequest int
}

func (r *objectErrorReader) Read(p []byte) (int, error) {
	if len(p) > r.maxRequest {
		r.maxRequest = len(p)
	}
	n := copy(p, r.body)
	r.body = r.body[n:]
	return n, r.err
}

func TestObjectReaderErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.Reader
	}{
		{"nil", nil},
		{"error_before_bytes", &objectErrorReader{err: errors.New("read failed")}},
		{"bytes_and_error", &objectErrorReader{body: "hello", err: errors.New("read failed")}},
		{"partial_bytes_and_error", &objectErrorReader{body: "he", err: errors.New("read failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := objectTestBinding("hello")
			if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, tc.body); err == nil {
				t.Fatal("reader failure accepted")
			}
		})
	}
	t.Run("bytes_and_eof", func(t *testing.T) {
		binding := objectTestBinding("hello")
		if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, &objectErrorReader{body: "hello", err: io.EOF}); err != nil {
			t.Fatalf("valid terminal EOF rejected: %v", err)
		}
	})
}

type objectCountingReader struct {
	read       int64
	maxRequest int
}

func (r *objectCountingReader) Read(p []byte) (int, error) {
	if len(p) > r.maxRequest {
		r.maxRequest = len(p)
	}
	for i := range p {
		p[i] = 'x'
	}
	r.read += int64(len(p))
	return len(p), nil
}

func TestObjectBoundedRead(t *testing.T) {
	for _, size := range []int64{0, 5} {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			binding := objectTestBinding(strings.Repeat("x", int(size)))
			reader := &objectCountingReader{}
			if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, reader); err == nil {
				t.Fatal("infinite extra bytes accepted")
			}
			if reader.read != size+1 {
				t.Fatalf("read %d bytes, want %d", reader.read, size+1)
			}
		})
	}
	t.Run("max_int64", func(t *testing.T) {
		binding := objectTestBinding("hello")
		binding.Size = math.MaxInt64
		reader := &objectErrorReader{err: errors.New("stop")}
		if err := verifyObjectBytes(binding, binding.ObjectID, binding.Version, reader); err == nil {
			t.Fatal("unread max-size object accepted")
		}
		if reader.maxRequest == 0 || reader.maxRequest > 32*1024 {
			t.Fatalf("max-size read request = %d, want 1..32768", reader.maxRequest)
		}
	})
}
