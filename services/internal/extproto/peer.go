// Package extproto implements the OpenShell extension protocol handshake
// (proto/extension.proto): every Describe call carries the gateway's
// PeerMetadata and the extension answers with its own. The gateway refuses to
// start when the major version or a required capability does not match, so
// both sides must be exact.
//
// Source of truth: crates/openshell-core/src/extension_protocol.rs in
// NVIDIA/OpenShell (PROTOCOL_MAJOR = 1, PROTOCOL_MINOR = 0).
package extproto

import (
	"fmt"
	"strings"

	extensionv1 "github.com/reversinglabs/rl-openshell/gen/extensionv1"
)

const (
	ProtocolMajor uint32 = 1
	ProtocolMinor uint32 = 0

	// Contract capability strings the gateway requires per extension family.
	MiddlewareContract  = "openshell.supervisor-middleware.contract"
	InterceptorContract = "openshell.gateway-interceptor.contract"
)

// Metadata builds the PeerMetadata an extension returns from Describe.
func Metadata(contract, implName, implVersion string, extra ...string) *extensionv1.PeerMetadata {
	caps := append([]string{contract}, extra...)
	return &extensionv1.PeerMetadata{
		ProtocolVersion:       &extensionv1.ProtocolVersion{Major: ProtocolMajor, Minor: ProtocolMinor},
		ImplementationName:    implName,
		ImplementationVersion: implVersion,
		SupportedCapabilities: caps,
		RequiredCapabilities:  []string{contract},
	}
}

// ValidateGateway mirrors the gateway-side negotiation so an incompatible
// gateway is rejected with FAILED_PRECONDITION at Describe time instead of
// failing on the first evaluation.
func ValidateGateway(gw *extensionv1.PeerMetadata, contract string) error {
	if gw == nil {
		return fmt.Errorf("gateway metadata missing")
	}
	pv := gw.GetProtocolVersion()
	if pv == nil {
		return fmt.Errorf("gateway protocol_version missing")
	}
	if pv.GetMajor() != ProtocolMajor {
		return fmt.Errorf("gateway protocol major %d, extension supports %d", pv.GetMajor(), ProtocolMajor)
	}
	if strings.TrimSpace(gw.GetImplementationName()) == "" {
		return fmt.Errorf("gateway implementation_name empty")
	}
	if !contains(gw.GetSupportedCapabilities(), contract) {
		return fmt.Errorf("gateway does not advertise %s", contract)
	}
	for _, req := range gw.GetRequiredCapabilities() {
		if req != contract {
			return fmt.Errorf("gateway requires unsupported capability %q", req)
		}
	}
	return nil
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
