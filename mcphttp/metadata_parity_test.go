package mcphttp

import (
	"net"
	"testing"

	"github.com/Rhodawk-AI/platform/internal/managementnet"
)

// TestEveryCanonicalMetadataEndpointIsBlocked keeps this transport in parity
// with notify: both refuse the shared list, so an endpoint added to it is
// refused here without another edit.
func TestEveryCanonicalMetadataEndpointIsBlocked(t *testing.T) {
	for _, addr := range managementnet.MetadataEndpoints() {
		if !isBlockedDialIP(net.IP(addr.AsSlice())) {
			t.Errorf("%s is not blocked", addr)
		}
	}
}
