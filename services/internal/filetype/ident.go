// Package filetype is the fast-path identifier: a few magic-number checks
// that run in microseconds so the middleware can apply a per-destination type
// policy without calling Spectra Core. Authoritative identification (4,800+
// formats) comes from Insight /scan on the deep path; this package only has
// to be right about the classes a type policy names.
package filetype

import "bytes"

type Kind string

const (
	Executable Kind = "executable" // PE, ELF, Mach-O, .NET
	Archive    Kind = "archive"    // zip, 7z, gzip, bzip2, xz, zstd, tar, rar
	Script     Kind = "script"     // shebang, PowerShell, batch heuristics
	Pickle     Kind = "pickle"     // Python pickle protocol 2+ stream (also PyTorch legacy .pt)
	Model      Kind = "model"      // safetensors, GGUF, ONNX
	Document   Kind = "document"   // PDF, OLE2 (legacy Office), RTF
	Image      Kind = "image"
	Text       Kind = "text" // JSON, YAML, plain text, source
	Unknown    Kind = "unknown"
)

func has(b []byte, prefix ...byte) bool { return bytes.HasPrefix(b, prefix) }

// Identify sniffs the first bytes of a body.
func Identify(b []byte) Kind {
	if len(b) == 0 {
		return Text
	}
	switch {
	case has(b, 'M', 'Z'):
		return Executable
	case has(b, 0x7f, 'E', 'L', 'F'):
		return Executable
	case has(b, 0xfe, 0xed, 0xfa, 0xce), has(b, 0xfe, 0xed, 0xfa, 0xcf),
		has(b, 0xce, 0xfa, 0xed, 0xfe), has(b, 0xcf, 0xfa, 0xed, 0xfe),
		has(b, 0xca, 0xfe, 0xba, 0xbe):
		return Executable
	case has(b, 'P', 'K', 0x03, 0x04), has(b, 'P', 'K', 0x05, 0x06):
		// zip family: also wheels, jars, docx, PyTorch >=1.6 .pt (zip of pickle+tensors)
		return Archive
	case has(b, '7', 'z', 0xbc, 0xaf, 0x27, 0x1c):
		return Archive
	case has(b, 0x1f, 0x8b), has(b, 'B', 'Z', 'h'), has(b, 0xfd, '7', 'z', 'X', 'Z', 0x00),
		has(b, 0x28, 0xb5, 0x2f, 0xfd), has(b, 'R', 'a', 'r', '!', 0x1a, 0x07):
		return Archive
	case len(b) > 262 && bytes.Equal(b[257:262], []byte("ustar")):
		return Archive
	case has(b, 0x80, 0x02), has(b, 0x80, 0x03), has(b, 0x80, 0x04), has(b, 0x80, 0x05):
		// pickle protocol 2-5 PROTO opcode
		return Pickle
	case has(b, 'G', 'G', 'U', 'F'):
		return Model
	case len(b) > 8 && isSafetensors(b):
		return Model
	case has(b, 0x08) && bytes.Contains(b[:min(len(b), 64)], []byte("onnx")):
		return Model
	case has(b, '%', 'P', 'D', 'F'):
		return Document
	case has(b, 0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1):
		return Document
	case has(b, '{', '\\', 'r', 't', 'f'):
		return Document
	case has(b, 0x89, 'P', 'N', 'G'), has(b, 0xff, 0xd8, 0xff), has(b, 'G', 'I', 'F', '8'),
		has(b, 'R', 'I', 'F', 'F'):
		return Image
	case has(b, '#', '!'):
		return Script
	}
	head := b[:min(len(b), 512)]
	if bytes.Contains(bytes.ToLower(head), []byte("powershell")) ||
		bytes.HasPrefix(bytes.TrimLeft(head, " \t\r\n"), []byte("@echo off")) {
		return Script
	}
	if looksText(head) {
		return Text
	}
	return Unknown
}

func isSafetensors(b []byte) bool {
	// u64 little-endian header length followed by a JSON object.
	n := uint64(0)
	for i := 7; i >= 0; i-- {
		n = n<<8 | uint64(b[i])
	}
	return n > 0 && n < 100<<20 && len(b) > 8 && b[8] == '{'
}

func looksText(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			return false
		}
	}
	return true
}
