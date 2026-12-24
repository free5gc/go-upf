package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-upf/internal/rules"
)

// TestCreatedPDRResponseIEsOmitsUEIPAddress is a regression test for the
// Created PDR / UE IP Address IE conditional-inclusion bug (free5gc/go-upf
// issue #65, TS 29.244 7.5.3.2 / 5.21): UE IP Address in Created PDR reports
// the address the UP chose, so it must only appear when the CP delegated
// allocation to the UP via the CHV4/CHV6 flag - never when the CP already
// supplied an address itself, and never when (as here) there's no UP-side
// allocator to report an address for a delegated one either.
func TestCreatedPDRResponseIEsOmitsUEIPAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		pdi  *rules.PDI
	}{
		{
			name: "CP-allocated address must not be echoed back",
			pdi:  &rules.PDI{UEIPAddress: &rules.UEIPAddress{Flags: 1 << 1, IPv4Address: net.ParseIP("10.60.0.1")}},
		},
		{
			name: "CP-delegated allocation is skipped, not fabricated, when no allocator exists",
			pdi:  &rules.PDI{UEIPAddress: &rules.UEIPAddress{Flags: ueIPAddressCHV4}},
		},
		{
			name: "no UE IP Address at all",
			pdi:  &rules.PDI{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changes := &rules.RuleChangeSet{CreatePDRs: []rules.PDRConfig{{PDRID: 1, PDI: tc.pdi}}}
			ies := createdPDRResponseIEs(changes, nil)
			require.Empty(t, ies)
		})
	}
}

// TestCreatedPDRResponseIEsEchoesUPAllocatedAddress covers the one case
// where the IE is included: the CP delegated allocation (CHV4) and an
// address was resolved for it.
func TestCreatedPDRResponseIEsEchoesUPAllocatedAddress(t *testing.T) {
	changes := &rules.RuleChangeSet{CreatePDRs: []rules.PDRConfig{{
		PDRID: 1,
		PDI: &rules.PDI{UEIPAddress: &rules.UEIPAddress{
			Flags: ueIPAddressCHV4, IPv4Address: net.ParseIP("10.60.0.1"),
		}},
	}}}
	ies := createdPDRResponseIEs(changes, nil)
	require.Len(t, ies, 1)
	fields, err := ies[0].UEIPAddress()
	require.NoError(t, err)
	require.Equal(t, "10.60.0.1", fields.IPv4Address.String())
}
