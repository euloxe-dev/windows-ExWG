//go:build windows && (amd64 || arm64)

package windowsroutes

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWFPStructABILayout(t *testing.T) {
	if got := unsafe.Sizeof(fwpByteBlob{}); got != 16 {
		t.Fatalf("fwpByteBlob size=%d want 16", got)
	}
	if got := unsafe.Offsetof(fwpByteBlob{}.data); got != 8 {
		t.Fatalf("fwpByteBlob.data offset=%d want 8", got)
	}
	if got := unsafe.Sizeof(fwpByteArray16{}); got != 16 {
		t.Fatalf("fwpByteArray16 size=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpV4AddrAndMask{}); got != 8 {
		t.Fatalf("fwpV4AddrAndMask size=%d want 8", got)
	}
	if got := unsafe.Offsetof(fwpV4AddrAndMask{}.mask); got != 4 {
		t.Fatalf("fwpV4AddrAndMask.mask offset=%d want 4", got)
	}
	if got := unsafe.Sizeof(fwpV6AddrAndMask{}); got != 17 {
		t.Fatalf("fwpV6AddrAndMask size=%d want 17", got)
	}
	if got := unsafe.Offsetof(fwpV6AddrAndMask{}.prefixLength); got != 16 {
		t.Fatalf("fwpV6AddrAndMask.prefixLength offset=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpValue0{}); got != 16 {
		t.Fatalf("fwpValue0 size=%d want 16", got)
	}
	if got := unsafe.Offsetof(fwpValue0{}.value); got != 8 {
		t.Fatalf("fwpValue0.value offset=%d want 8", got)
	}
	if got := unsafe.Sizeof(fwpmDisplayData0{}); got != 16 {
		t.Fatalf("fwpmDisplayData0 size=%d want 16", got)
	}
	if got := unsafe.Sizeof(fwpmAction0{}); got != 20 {
		t.Fatalf("fwpmAction0 size=%d want 20", got)
	}
	if got := unsafe.Offsetof(fwpmAction0{}.filterType); got != 4 {
		t.Fatalf("fwpmAction0.filterType offset=%d want 4", got)
	}
	if got := unsafe.Sizeof(fwpmFilterCondition0{}); got != 40 {
		t.Fatalf("fwpmFilterCondition0 size=%d want 40", got)
	}
	if got := unsafe.Offsetof(fwpmFilterCondition0{}.matchType); got != 16 {
		t.Fatalf("fwpmFilterCondition0.matchType offset=%d want 16", got)
	}
	if got := unsafe.Offsetof(fwpmFilterCondition0{}.conditionValue); got != 24 {
		t.Fatalf("fwpmFilterCondition0.conditionValue offset=%d want 24", got)
	}
	if got := unsafe.Sizeof(fwpmFilter0{}); got != 200 {
		t.Fatalf("fwpmFilter0 size=%d want 200", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.displayData); got != 16 {
		t.Fatalf("fwpmFilter0.displayData offset=%d want 16", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.flags); got != 32 {
		t.Fatalf("fwpmFilter0.flags offset=%d want 32", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.providerKey); got != 40 {
		t.Fatalf("fwpmFilter0.providerKey offset=%d want 40", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.layerKey); got != 64 {
		t.Fatalf("fwpmFilter0.layerKey offset=%d want 64", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.subLayerKey); got != 80 {
		t.Fatalf("fwpmFilter0.subLayerKey offset=%d want 80", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.weight); got != 96 {
		t.Fatalf("fwpmFilter0.weight offset=%d want 96", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.numFilterConditions); got != 112 {
		t.Fatalf("fwpmFilter0.numFilterConditions offset=%d want 112", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.filterCondition); got != 120 {
		t.Fatalf("fwpmFilter0.filterCondition offset=%d want 120", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.action); got != 128 {
		t.Fatalf("fwpmFilter0.action offset=%d want 128", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.providerContextKey); got != 152 {
		t.Fatalf("fwpmFilter0.providerContextKey offset=%d want 152", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.reserved); got != 168 {
		t.Fatalf("fwpmFilter0.reserved offset=%d want 168", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.filterID); got != 176 {
		t.Fatalf("fwpmFilter0.filterID offset=%d want 176", got)
	}
	if got := unsafe.Offsetof(fwpmFilter0{}.effectiveWeight); got != 184 {
		t.Fatalf("fwpmFilter0.effectiveWeight offset=%d want 184", got)
	}
	if got := unsafe.Sizeof(fwpmProvider0{}); got != 64 {
		t.Fatalf("fwpmProvider0 size=%d want 64", got)
	}
	if got := unsafe.Sizeof(fwpmSession0{}); got != 72 {
		t.Fatalf("fwpmSession0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(fwpmSublayer0{}); got != 72 {
		t.Fatalf("fwpmSublayer0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(mibTCPRow{}); got != 20 {
		t.Fatalf("mibTCPRow size=%d want 20", got)
	}
}

func TestLocalSystemSecurityDescriptor(t *testing.T) {
	sd, err := localSystemSecurityDescriptor()
	if err != nil {
		t.Fatalf("localSystemSecurityDescriptor failed: %v", err)
	}
	if sd == nil || !sd.IsValid() || sd.Length() == 0 {
		t.Fatalf("invalid security descriptor: %+v", sd)
	}
}

func TestWFPPrefixConversions(t *testing.T) {
	v4 := ipv4PrefixToWFP(netip.MustParsePrefix("192.168.12.34/16"))
	if v4.addr != 0xc0a80000 || v4.mask != 0xffff0000 {
		t.Fatalf("192.168/16 = %#x/%#x, want 0xc0a80000/0xffff0000", v4.addr, v4.mask)
	}
	rfc172 := ipv4PrefixToWFP(netip.MustParsePrefix("172.16.0.0/12"))
	if rfc172.addr != 0xac100000 || rfc172.mask != 0xfff00000 {
		t.Fatalf("172.16/12 = %#x/%#x, want 0xac100000/0xfff00000", rfc172.addr, rfc172.mask)
	}
	bcast := ipv4PrefixToWFP(netip.MustParsePrefix("255.255.255.255/32"))
	if bcast.addr != 0xffffffff || bcast.mask != 0xffffffff {
		t.Fatalf("255.255.255.255/32 = %#x/%#x", bcast.addr, bcast.mask)
	}
	v6 := ipv6PrefixToWFP(netip.MustParsePrefix("fc00::1/7"))
	if v6.addr[0] != 0xfc || v6.addr[15] != 0 || v6.prefixLength != 7 {
		t.Fatalf("fc00::/7 = %x /%d", v6.addr, v6.prefixLength)
	}
}

func TestInstallWFPFiltersSplitVsFullTunnel(t *testing.T) {
	sd, err := localSystemSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	dummyApp := &fwpByteBlob{size: 4, data: new(uint8)}

	type recordedFilter struct {
		name      string
		layer     windows.GUID
		weight    uint8
		action    uint32
		flags     uint32
		condCount int
	}

	collect := func(fullTunnel bool) []recordedFilter {
		var out []recordedFilter
		err := installWFPFilters(func(name string, layer windows.GUID, weight uint8, action uint32, flags uint32, conds []fwpmFilterCondition0) error {
			out = append(out, recordedFilter{
				name:      name,
				layer:     layer,
				weight:    weight,
				action:    action,
				flags:     flags,
				condCount: len(conds),
			})
			return nil
		}, dummyApp, sd, 123456, fullTunnel)
		if err != nil {
			t.Fatalf("installWFPFilters(fullTunnel=%t) error: %v", fullTunnel, err)
		}
		return out
	}

	splitFilters := collect(false)
	if len(splitFilters) != 12 {
		t.Fatalf("split mode filter count = %d, want 12 (4 core DNS + 4 loopback DNS + 4 block external DNS)", len(splitFilters))
	}
	for _, f := range splitFilters {
		if f.weight == 0 && f.action == fwpActionBlock {
			t.Fatalf("split mode must not install catch-all blockAll filter: %+v", f)
		}
	}

	fullFilters := collect(true)
	blockAllCount := 0
	dnsBlockCount := 0
	servicePermitCount := 0
	lanPermitCount := 0
	for _, f := range fullFilters {
		if f.weight == 0 && f.action == fwpActionBlock && f.condCount == 0 {
			blockAllCount++
		}
		if f.weight == 14 && f.action == fwpActionBlock {
			dnsBlockCount++
		}
		if f.weight == 15 && f.action == fwpActionPermit && f.flags == fwpmFilterFlagClearRight {
			servicePermitCount++
		}
		if f.weight == 12 && f.action == fwpActionPermit && (f.name == "Ex WG Permit LAN connect-v4" || f.name == "Ex WG Permit LAN recv-v4" || f.name == "Ex WG Permit LAN connect-v6" || f.name == "Ex WG Permit LAN recv-v6") {
			lanPermitCount++
		}
	}
	if blockAllCount != 4 {
		t.Fatalf("full tunnel must install 4 blockAll filters (V4/V6 connect/recv), got %d", blockAllCount)
	}
	if dnsBlockCount != 4 {
		t.Fatalf("full tunnel must install 4 DNS block filters, got %d", dnsBlockCount)
	}
	if servicePermitCount != 4 {
		t.Fatalf("full tunnel must permit AWG LocalSystem service on 4 layers, got %d", servicePermitCount)
	}
	if lanPermitCount != 4 {
		t.Fatalf("full tunnel must preserve LAN on 4 layers, got %d", lanPermitCount)
	}
}

func TestIPv4FromMIBAddr(t *testing.T) {
	// 192.168.8.84 in network byte order read as little-endian uint32.
	raw := binary.LittleEndian.Uint32([]byte{192, 168, 8, 84})
	if got := ipv4FromMIBAddr(raw); got != netip.MustParseAddr("192.168.8.84") {
		t.Fatalf("ipv4FromMIBAddr = %s, want 192.168.8.84", got)
	}
}

func TestShouldResetTCPConnection(t *testing.T) {
	tun := map[netip.Addr]bool{
		netip.MustParseAddr("10.66.64.6"): true,
	}
	cases := []struct {
		name   string
		state  uint32
		local  string
		remote string
		want   bool
	}{
		{"stale physical public estab", mibTCPStateEstab, "192.168.8.84", "104.18.124.108", true},
		{"stale physical public syn_sent", mibTCPStateSynSent, "192.168.8.84", "17.253.97.138", true},
		{"physical to LAN 192.168", mibTCPStateEstab, "192.168.8.84", "192.168.8.136", false},
		{"physical to LAN 10.x", mibTCPStateEstab, "192.168.8.84", "10.0.0.1", false},
		{"physical to LAN 172.16", mibTCPStateEstab, "192.168.8.84", "172.16.5.9", false},
		{"tunnel to public", mibTCPStateEstab, "10.66.64.6", "142.251.152.120", false},
		{"loopback socket", mibTCPStateEstab, "127.0.0.1", "127.0.0.1", false},
		{"listening socket", 2, "192.168.8.84", "0.0.0.0", false},
		{"time_wait socket", 11, "192.168.8.84", "104.18.124.108", false},
	}
	for _, tc := range cases {
		got := shouldResetTCPConnection(tc.state, netip.MustParseAddr(tc.local), netip.MustParseAddr(tc.remote), tun)
		if got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}
