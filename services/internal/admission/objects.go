package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// objectBinding must come from a trusted, server-owned record.
type objectBinding struct {
	ObjectID string
	Version  string
	Digest   string
	Size     int64
}

// verifyObjectBytes checks local matching only. The caller must obtain observed
// metadata from a trusted storage adapter; this establishes neither provenance
// nor immutability, and grants no server authority.
func verifyObjectBytes(expected objectBinding, observedObjectID string, observedVersion string, body io.Reader) error {
	if expected.ObjectID == "" || expected.Version == "" || expected.Size < 0 {
		return errors.New("invalid object binding")
	}
	if len(expected.Digest) != 71 || expected.Digest[:7] != "sha256:" {
		return errors.New("invalid object digest")
	}
	for _, c := range expected.Digest[7:] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("invalid object digest")
		}
	}
	if observedObjectID != expected.ObjectID || observedVersion != expected.Version {
		return errors.New("object metadata mismatch")
	}
	if body == nil {
		return errors.New("missing object reader")
	}
	hash := sha256.New()
	var buffer [32 * 1024]byte
	var count int64
	emptyReads := 0
	for {
		// Once Size bytes are consumed, probe for just one extra byte. Never
		// calculate Size+1: Size may be math.MaxInt64.
		limit := int64(len(buffer))
		if remaining := expected.Size - count; remaining < limit {
			limit = remaining
		}
		if limit == 0 {
			limit = 1
		}
		n, err := body.Read(buffer[:int(limit)])
		if n < 0 || n > int(limit) {
			return errors.New("invalid object reader count")
		}
		if n > 0 {
			if count == expected.Size {
				return errors.New("object exceeds bound size")
			}
			count += int64(n)
			_, _ = hash.Write(buffer[:n])
			emptyReads = 0
		} else {
			emptyReads++
		}
		if err != nil {
			if err != io.EOF {
				return fmt.Errorf("read object: %w", err)
			}
			break
		}
		if emptyReads >= 100 {
			return io.ErrNoProgress
		}
	}
	if count != expected.Size {
		return errors.New("object size mismatch")
	}
	if "sha256:"+hex.EncodeToString(hash.Sum(nil)) != expected.Digest {
		return errors.New("object digest mismatch")
	}
	return nil
}
