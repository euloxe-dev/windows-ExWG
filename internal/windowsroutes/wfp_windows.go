//go:build windows && (amd64 || arm64)

package windowsroutes

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"nexusclient/internal/debuglog"
)

const (
	fwpActionFlagTerminating uint32 = 0x00001000
	fwpActionBlock           uint32 = 0x00000001 | fwpActionFlagTerminating
	fwpActionPermit          uint32 = 0x00000002 | fwpActionFlagTerminating

	fwpMatchEqual       uint32 = 0
	fwpMatchFlagsAllSet uint32 = 6

	fwpDataTypeUint8                  uint = 1
	fwpDataTypeUint16                 uint = 2
	fwpDataTypeUint32                 uint = 3
	fwpDataTypeUint64                 uint = 4
	fwpDataTypeByteArray16            uint = 11
	fwpDataTypeByteBlob               uint = 12
	fwpDataTypeSecurityDescriptor     uint = 14
	fwpDataTypeV4AddrMask             uint = 0x100
	fwpDataTypeV6AddrMask             uint = 0x101

	fwpConditionFlagIsLoopback uint32 = 0x00000001
	fwpmFilterFlagClearRight   uint32 = 0x00000008
	fwpmSessionFlagDynamic     uint32 = 0x00000001
	rpcCAuthNWinNT             uint32 = 10
	fwpActrlMatchFilter        uint32 = 1

	ipProtoTCP    uint8 = 6
	ipProtoUDP    uint8 = 17
	ipProtoICMPV6 uint8 = 58
)

var (
	fwpuclntDLL               = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0       = fwpuclntDLL.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0      = fwpuclntDLL.NewProc("FwpmEngineClose0")
	procFwpmProviderAdd0      = fwpuclntDLL.NewProc("FwpmProviderAdd0")
	procFwpmSubLayerAdd0      = fwpuclntDLL.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0        = fwpuclntDLL.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0 = fwpuclntDLL.NewProc("FwpmFilterDeleteById0")
	procFwpmTransactionBegin0 = fwpuclntDLL.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0 = fwpuclntDLL.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0 = fwpuclntDLL.NewProc("FwpmTransactionAbort0")
	procFwpmGetAppIdFromFile0 = fwpuclntDLL.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0       = fwpuclntDLL.NewProc("FwpmFreeMemory0")
)

var (
	guidLayerALEAuthConnectV4    = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	guidLayerALEAuthRecvAcceptV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	guidLayerALEAuthConnectV6    = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	guidLayerALEAuthRecvAcceptV6 = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	guidConditionIPLocalInterface = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	guidConditionIPRemoteAddress  = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	guidConditionIPLocalAddress   = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	guidConditionIPProtocol       = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	guidConditionIPLocalPort      = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	guidConditionIPRemotePort     = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	guidConditionALEAppID         = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	guidConditionALEUserID        = windows.GUID{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
	guidConditionFlags            = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

	guidConditionICMPType = guidConditionIPLocalPort
	guidConditionICMPCode = guidConditionIPRemotePort

	wfpV6LinkLocal             = fwpV6AddrAndMask{addr: [16]uint8{0xfe, 0x80}, prefixLength: 10}
	wfpV6DHCPMulticastLink     = fwpByteArray16{byteArray16: [16]uint8{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02}}
	wfpV6DHCPMulticastSite     = fwpByteArray16{byteArray16: [16]uint8{0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x03}}
	wfpV6RouterMulticastLink   = fwpByteArray16{byteArray16: [16]uint8{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02}}
	wfpV6Loopback              = fwpByteArray16{byteArray16: [16]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	wfpV4LoopbackHostOrder     = uint32(0x7f000001) // 127.0.0.1 in host byte order
	wfpV4BroadcastHostOrder    = uint32(0xffffffff)
	wfpV4LocalPrefixes         = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	wfpV6LocalPrefixes = []netip.Prefix{
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// Win32 WFP ABI structs matching Windows x64/arm64 fwptypes.h & fwpmtypes.h.
type fwpByteBlob struct {
	size uint32
	data *uint8
}

type fwpByteArray16 struct {
	byteArray16 [16]uint8
}

type fwpV4AddrAndMask struct {
	addr uint32
	mask uint32
}

type fwpV6AddrAndMask struct {
	addr         [16]uint8
	prefixLength uint8
}

type fwpValue0 struct {
	dataType uint
	value    uintptr
}

type fwpConditionValue0 fwpValue0

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmAction0 struct {
	actionType uint32
	filterType windows.GUID
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpConditionValue0
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint8
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	offset1             [4]byte // matches C union 8-byte alignment for providerContextKey/rawContext
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

type wfpFirewall struct {
	mu          sync.Mutex
	session     uintptr
	providerKey windows.GUID
	subLayerKey windows.GUID
	filterIDs   []uint64
	fullTunnel  bool
	configured  bool
}

func openWFPFirewall() (*wfpFirewall, error) {
	displayData, err := newWFPDisplayData("Ex WG", "Ex WG dynamic session")
	if err != nil {
		return nil, err
	}
	sessionSpec := fwpmSession0{
		displayData:          displayData,
		flags:                fwpmSessionFlagDynamic,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var handle uintptr
	if err := fwpmEngineOpen0(nil, rpcCAuthNWinNT, nil, &sessionSpec, unsafe.Pointer(&handle)); err != nil {
		return nil, fmt.Errorf("FwpmEngineOpen0: %w", err)
	}
	runtime.KeepAlive(displayData)

	providerKey, err := windows.GenerateGUID()
	if err != nil {
		_ = fwpmEngineClose0(handle)
		return nil, err
	}
	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		_ = fwpmEngineClose0(handle)
		return nil, err
	}

	if err := runWFPTransaction(handle, func() error {
		provDisplay, err := newWFPDisplayData("Ex WG", "Ex WG WFP provider")
		if err != nil {
			return err
		}
		provider := fwpmProvider0{
			providerKey: providerKey,
			displayData: provDisplay,
		}
		if err := fwpmProviderAdd0(handle, &provider); err != nil {
			return fmt.Errorf("FwpmProviderAdd0: %w", err)
		}
		runtime.KeepAlive(provDisplay)

		subDisplay, err := newWFPDisplayData("Ex WG filters", "Ex WG DNS and Full TUN leak protection")
		if err != nil {
			return err
		}
		sublayer := fwpmSublayer0{
			subLayerKey: subLayerKey,
			displayData: subDisplay,
			providerKey: &providerKey,
			weight:      ^uint16(0),
		}
		if err := fwpmSubLayerAdd0(handle, &sublayer); err != nil {
			return fmt.Errorf("FwpmSubLayerAdd0: %w", err)
		}
		runtime.KeepAlive(subDisplay)
		return nil
	}); err != nil {
		_ = fwpmEngineClose0(handle)
		return nil, err
	}

	debuglog.Event("WFP.open", "dynamic session opened; provider=%v sublayer=%v", providerKey, subLayerKey)
	return &wfpFirewall{
		session:     handle,
		providerKey: providerKey,
		subLayerKey: subLayerKey,
	}, nil
}

func (fw *wfpFirewall) applyMode(tunnelLUID uint64, fullTunnel bool) error {
	if fw == nil {
		return errors.New("WFP-сессия не открыта")
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.session == 0 {
		return errors.New("WFP-сессия закрыта")
	}

	appID, err := currentProcessAppID()
	if err != nil {
		return fmt.Errorf("FwpmGetAppIdFromFileName0: %w", err)
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&appID))

	var systemSD *windows.SECURITY_DESCRIPTOR
	if fullTunnel {
		systemSD, err = localSystemSecurityDescriptor()
		if err != nil {
			return fmt.Errorf("localSystemSecurityDescriptor: %w", err)
		}
	}

	var installed []uint64
	err = runWFPTransaction(fw.session, func() error {
		for _, id := range fw.filterIDs {
			if delErr := fwpmFilterDeleteById0(fw.session, id); delErr != nil {
				return fmt.Errorf("FwpmFilterDeleteById0(%d): %w", id, delErr)
			}
		}
		add := func(name string, layer windows.GUID, weight uint8, action uint32, flags uint32, conditions []fwpmFilterCondition0) error {
			disp, err := newWFPDisplayData(name, "")
			if err != nil {
				return err
			}
			filter := fwpmFilter0{
				displayData: disp,
				flags:       flags,
				providerKey: &fw.providerKey,
				layerKey:    layer,
				subLayerKey: fw.subLayerKey,
				weight:      fwpValue0{dataType: fwpDataTypeUint8, value: uintptr(weight)},
				action:      fwpmAction0{actionType: action},
			}
			if len(conditions) > 0 {
				filter.numFilterConditions = uint32(len(conditions))
				filter.filterCondition = &conditions[0]
			}
			var filterID uint64
			if err := fwpmFilterAdd0(fw.session, &filter, &filterID); err != nil {
				return fmt.Errorf("FwpmFilterAdd0(%s): %w", name, err)
			}
			runtime.KeepAlive(disp)
			runtime.KeepAlive(conditions)
			installed = append(installed, filterID)
			return nil
		}

		if err := installWFPFilters(add, appID, systemSD, tunnelLUID, fullTunnel); err != nil {
			return err
		}
		runtime.KeepAlive(systemSD)
		return nil
	})
	if err != nil {
		return err
	}
	fw.filterIDs = installed
	fw.fullTunnel = fullTunnel
	fw.configured = true
	debuglog.Event("WFP.apply", "fullTunnel=%t tunnelLUID=%d filters=%d", fullTunnel, tunnelLUID, len(installed))
	return nil
}

func (fw *wfpFirewall) modeLabel() string {
	if fw == nil {
		return "inactive"
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.session == 0 || !fw.configured {
		return "inactive"
	}
	if fw.fullTunnel {
		return fmt.Sprintf("full-tunnel-lock (filters=%d)", len(fw.filterIDs))
	}
	return fmt.Sprintf("split-dns-lock (filters=%d)", len(fw.filterIDs))
}

func (fw *wfpFirewall) close() error {
	if fw == nil {
		return nil
	}
	fw.mu.Lock()
	handle := fw.session
	fw.session = 0
	fw.filterIDs = nil
	fw.configured = false
	fw.mu.Unlock()
	if handle == 0 {
		return nil
	}
	err := fwpmEngineClose0(handle)
	debuglog.Event("WFP.close", "closed; err=%v", err)
	return err
}

type wfpAddFilterFunc func(name string, layer windows.GUID, weight uint8, action uint32, flags uint32, conditions []fwpmFilterCondition0) error

func installWFPFilters(add wfpAddFilterFunc, appID *fwpByteBlob, systemSD *windows.SECURITY_DESCRIPTOR, tunnelLUID uint64, fullTunnel bool) error {
	allLayers := []struct {
		suffix string
		guid   windows.GUID
		v6     bool
	}{
		{"connect-v4", guidLayerALEAuthConnectV4, false},
		{"recv-v4", guidLayerALEAuthRecvAcceptV4, false},
		{"connect-v6", guidLayerALEAuthConnectV6, true},
		{"recv-v6", guidLayerALEAuthRecvAcceptV6, true},
	}

	// Weight 15 (Full TUN): permit ExWGCore.exe /tunnelservice (running as LocalSystem)
	// unrestricted outer AWG UDP/TCP transport across physical adapters.
	if fullTunnel {
		sdBlob := fwpByteBlob{
			size: systemSD.Length(),
			data: (*uint8)(unsafe.Pointer(systemSD)),
		}
		serviceConds := []fwpmFilterCondition0{
			{
				fieldKey:       guidConditionALEAppID,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteBlob, value: uintptr(unsafe.Pointer(appID))},
			},
			{
				fieldKey:       guidConditionALEUserID,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeSecurityDescriptor, value: uintptr(unsafe.Pointer(&sdBlob))},
			},
		}
		for _, layer := range allLayers {
			if err := add("Ex WG Permit AWG service "+layer.suffix, layer.guid, 15, fwpActionPermit, fwpmFilterFlagClearRight, serviceConds); err != nil {
				return err
			}
		}
		runtime.KeepAlive(&sdBlob)
	}

	// Weight 15: permit ExWGCore.exe itself on port 53 so configured UDP/TCP
	// upstream DNS servers keep working (restricted to Nexus LUID in Full TUN).
	for _, layer := range allLayers {
		coreDNSConds := []fwpmFilterCondition0{
			{
				fieldKey:       guidConditionALEAppID,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteBlob, value: uintptr(unsafe.Pointer(appID))},
			},
			{
				fieldKey:       guidConditionIPRemotePort,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(53)},
			},
			{
				fieldKey:       guidConditionIPProtocol,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)},
			},
			{
				fieldKey:       guidConditionIPProtocol,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoTCP)},
			},
		}
		luidCopy := tunnelLUID
		if fullTunnel {
			coreDNSConds = append(coreDNSConds, fwpmFilterCondition0{
				fieldKey:       guidConditionIPLocalInterface,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint64, value: uintptr(unsafe.Pointer(&luidCopy))},
			})
		}
		if err := add("Ex WG Permit core DNS "+layer.suffix, layer.guid, 15, fwpActionPermit, 0, coreDNSConds); err != nil {
			return err
		}
		runtime.KeepAlive(&luidCopy)
	}

	// Weight 15: permit local DNS (127.0.0.1:53 and [::1]:53) for Windows & apps.
	v6Loop := wfpV6Loopback
	for _, layer := range allLayers {
		allowLocalDNS := []fwpmFilterCondition0{
			{
				fieldKey:       guidConditionIPRemotePort,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(53)},
			},
			{
				fieldKey:       guidConditionIPProtocol,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)},
			},
			{
				fieldKey:       guidConditionIPProtocol,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoTCP)},
			},
		}
		if layer.v6 {
			allowLocalDNS = append(allowLocalDNS, fwpmFilterCondition0{
				fieldKey:       guidConditionIPRemoteAddress,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteArray16, value: uintptr(unsafe.Pointer(&v6Loop))},
			})
		} else {
			allowLocalDNS = append(allowLocalDNS, fwpmFilterCondition0{
				fieldKey:       guidConditionIPRemoteAddress,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint32, value: uintptr(wfpV4LoopbackHostOrder)},
			})
		}
		if err := add("Ex WG Allow loopback DNS "+layer.suffix, layer.guid, 15, fwpActionPermit, 0, allowLocalDNS); err != nil {
			return err
		}
	}
	runtime.KeepAlive(&v6Loop)

	// Weight 14: block all other UDP/TCP port 53 traffic to eliminate Windows
	// SMHNR leaks to physical router/ISP DNS and hardcoded external resolvers.
	denyDNSConds := []fwpmFilterCondition0{
		{
			fieldKey:       guidConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(53)},
		},
		{
			fieldKey:       guidConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)},
		},
		{
			fieldKey:       guidConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoTCP)},
		},
	}
	for _, layer := range allLayers {
		if err := add("Ex WG Block external DNS "+layer.suffix, layer.guid, 14, fwpActionBlock, 0, denyDNSConds); err != nil {
			return err
		}
	}

	if !fullTunnel {
		return nil
	}

	// --- Full TUN mode strict kernel isolation (preserving local LAN) ---

	// Weight 13: permit loopback.
	loopbackConds := []fwpmFilterCondition0{{
		fieldKey:       guidConditionFlags,
		matchType:      fwpMatchFlagsAllSet,
		conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint32, value: uintptr(fwpConditionFlagIsLoopback)},
	}}
	for _, layer := range allLayers {
		if err := add("Ex WG Permit loopback "+layer.suffix, layer.guid, 13, fwpActionPermit, 0, loopbackConds); err != nil {
			return err
		}
	}

	// Weight 12: permit all traffic over the Nexus Wintun interface.
	luidValue := tunnelLUID
	tunConds := []fwpmFilterCondition0{{
		fieldKey:       guidConditionIPLocalInterface,
		matchType:      fwpMatchEqual,
		conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint64, value: uintptr(unsafe.Pointer(&luidValue))},
	}}
	for _, layer := range allLayers {
		if err := add("Ex WG Permit TUN "+layer.suffix, layer.guid, 12, fwpActionPermit, 0, tunConds); err != nil {
			return err
		}
	}
	runtime.KeepAlive(&luidValue)

	// Weight 12: permit DHCPv4, DHCPv6, and NDP so physical links renew cleanly.
	if err := installDHCPAndNDPFilters(add, 12); err != nil {
		return err
	}

	// Weight 12: permit LAN / multicast / broadcast ranges so local routers,
	// printers, SMB shares, and local streaming keep working (port 53 stays
	// blocked by Weight 14 above).
	v4Masks := make([]fwpV4AddrAndMask, 0, len(wfpV4LocalPrefixes))
	v4LANConds := make([]fwpmFilterCondition0, 0, len(wfpV4LocalPrefixes))
	for _, prefix := range wfpV4LocalPrefixes {
		v4Masks = append(v4Masks, ipv4PrefixToWFP(prefix))
	}
	for i := range v4Masks {
		v4LANConds = append(v4LANConds, fwpmFilterCondition0{
			fieldKey:       guidConditionIPRemoteAddress,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{dataType: fwpDataTypeV4AddrMask, value: uintptr(unsafe.Pointer(&v4Masks[i]))},
		})
	}
	if err := add("Ex WG Permit LAN connect-v4", guidLayerALEAuthConnectV4, 12, fwpActionPermit, 0, v4LANConds); err != nil {
		return err
	}
	if err := add("Ex WG Permit LAN recv-v4", guidLayerALEAuthRecvAcceptV4, 12, fwpActionPermit, 0, v4LANConds); err != nil {
		return err
	}
	runtime.KeepAlive(v4Masks)

	v6Masks := make([]fwpV6AddrAndMask, 0, len(wfpV6LocalPrefixes))
	v6LANConds := make([]fwpmFilterCondition0, 0, len(wfpV6LocalPrefixes))
	for _, prefix := range wfpV6LocalPrefixes {
		v6Masks = append(v6Masks, ipv6PrefixToWFP(prefix))
	}
	for i := range v6Masks {
		v6LANConds = append(v6LANConds, fwpmFilterCondition0{
			fieldKey:       guidConditionIPRemoteAddress,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{dataType: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(&v6Masks[i]))},
		})
	}
	if err := add("Ex WG Permit LAN connect-v6", guidLayerALEAuthConnectV6, 12, fwpActionPermit, 0, v6LANConds); err != nil {
		return err
	}
	if err := add("Ex WG Permit LAN recv-v6", guidLayerALEAuthRecvAcceptV6, 12, fwpActionPermit, 0, v6LANConds); err != nil {
		return err
	}
	runtime.KeepAlive(v6Masks)

	// Weight 0: block all remaining public IPv4 & IPv6 traffic outside Nexus.
	for _, layer := range allLayers {
		if err := add("Ex WG Block non-tunnel "+layer.suffix, layer.guid, 0, fwpActionBlock, 0, nil); err != nil {
			return err
		}
	}
	return nil
}

func installDHCPAndNDPFilters(add wfpAddFilterFunc, weight uint8) error {
	// DHCPv4 outbound & inbound.
	dhcpV4Out := []fwpmFilterCondition0{
		{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)}},
		{fieldKey: guidConditionIPLocalPort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(68)}},
		{fieldKey: guidConditionIPRemotePort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(67)}},
		{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint32, value: uintptr(wfpV4BroadcastHostOrder)}},
	}
	if err := add("Ex WG Permit DHCPv4 out", guidLayerALEAuthConnectV4, weight, fwpActionPermit, 0, dhcpV4Out); err != nil {
		return err
	}
	dhcpV4In := []fwpmFilterCondition0{
		{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)}},
		{fieldKey: guidConditionIPLocalPort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(68)}},
		{fieldKey: guidConditionIPRemotePort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(67)}},
	}
	if err := add("Ex WG Permit DHCPv4 in", guidLayerALEAuthRecvAcceptV4, weight, fwpActionPermit, 0, dhcpV4In); err != nil {
		return err
	}

	// DHCPv6 outbound & inbound.
	linkLocal := wfpV6LinkLocal
	dhcpLink := wfpV6DHCPMulticastLink
	dhcpSite := wfpV6DHCPMulticastSite
	dhcpV6Out := []fwpmFilterCondition0{
		{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)}},
		{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteArray16, value: uintptr(unsafe.Pointer(&dhcpLink))}},
		{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteArray16, value: uintptr(unsafe.Pointer(&dhcpSite))}},
		{fieldKey: guidConditionIPRemotePort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(547)}},
		{fieldKey: guidConditionIPLocalAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(&linkLocal))}},
		{fieldKey: guidConditionIPLocalPort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(546)}},
	}
	if err := add("Ex WG Permit DHCPv6 out", guidLayerALEAuthConnectV6, weight, fwpActionPermit, 0, dhcpV6Out); err != nil {
		return err
	}
	dhcpV6In := []fwpmFilterCondition0{
		{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoUDP)}},
		{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(&linkLocal))}},
		{fieldKey: guidConditionIPRemotePort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(547)}},
		{fieldKey: guidConditionIPLocalAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(&linkLocal))}},
		{fieldKey: guidConditionIPLocalPort, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(546)}},
	}
	if err := add("Ex WG Permit DHCPv6 in", guidLayerALEAuthRecvAcceptV6, weight, fwpActionPermit, 0, dhcpV6In); err != nil {
		return err
	}

	// NDP ICMPv6 types 133..137.
	routerMulticast := wfpV6RouterMulticastLink
	if err := add("Ex WG Permit NDP 133", guidLayerALEAuthConnectV6, weight, fwpActionPermit, 0, []fwpmFilterCondition0{
		{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoICMPV6)}},
		{fieldKey: guidConditionICMPType, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(133)}},
		{fieldKey: guidConditionICMPCode, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(0)}},
		{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeByteArray16, value: uintptr(unsafe.Pointer(&routerMulticast))}},
	}); err != nil {
		return err
	}
	for _, icmpType := range []uint16{134, 137} {
		if err := add(fmt.Sprintf("Ex WG Permit NDP %d", icmpType), guidLayerALEAuthRecvAcceptV6, weight, fwpActionPermit, 0, []fwpmFilterCondition0{
			{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoICMPV6)}},
			{fieldKey: guidConditionICMPType, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(icmpType)}},
			{fieldKey: guidConditionICMPCode, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(0)}},
			{fieldKey: guidConditionIPRemoteAddress, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(&linkLocal))}},
		}); err != nil {
			return err
		}
	}
	for _, icmpType := range []uint16{135, 136} {
		conds := []fwpmFilterCondition0{
			{fieldKey: guidConditionIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint8, value: uintptr(ipProtoICMPV6)}},
			{fieldKey: guidConditionICMPType, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(icmpType)}},
			{fieldKey: guidConditionICMPCode, matchType: fwpMatchEqual, conditionValue: fwpConditionValue0{dataType: fwpDataTypeUint16, value: uintptr(0)}},
		}
		if err := add(fmt.Sprintf("Ex WG Permit NDP %d out", icmpType), guidLayerALEAuthConnectV6, weight, fwpActionPermit, 0, conds); err != nil {
			return err
		}
		if err := add(fmt.Sprintf("Ex WG Permit NDP %d in", icmpType), guidLayerALEAuthRecvAcceptV6, weight, fwpActionPermit, 0, conds); err != nil {
			return err
		}
	}
	runtime.KeepAlive(&linkLocal)
	runtime.KeepAlive(&dhcpLink)
	runtime.KeepAlive(&dhcpSite)
	runtime.KeepAlive(&routerMulticast)
	return nil
}

func ipv4PrefixToWFP(prefix netip.Prefix) fwpV4AddrAndMask {
	masked := prefix.Masked()
	raw := masked.Addr().As4()
	bits := masked.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << uint(32-bits)
	}
	return fwpV4AddrAndMask{
		addr: binary.BigEndian.Uint32(raw[:]),
		mask: mask,
	}
}

func ipv6PrefixToWFP(prefix netip.Prefix) fwpV6AddrAndMask {
	masked := prefix.Masked()
	return fwpV6AddrAndMask{
		addr:         masked.Addr().As16(),
		prefixLength: uint8(masked.Bits()),
	}
}

func localSystemSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	access := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.ACCESS_MASK(fwpActrlMatchFilter),
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}
	dacl, err := windows.ACLFromEntries(access, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, err
	}
	return sd.ToSelfRelative()
}

func currentProcessAppID() (*fwpByteBlob, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return nil, err
	}
	var appID *fwpByteBlob
	if err := fwpmGetAppIdFromFileName0(pathPtr, unsafe.Pointer(&appID)); err != nil {
		return nil, err
	}
	return appID, nil
}

func newWFPDisplayData(name, description string) (fwpmDisplayData0, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fwpmDisplayData0{}, err
	}
	descPtr, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return fwpmDisplayData0{}, err
	}
	return fwpmDisplayData0{name: namePtr, description: descPtr}, nil
}

func runWFPTransaction(handle uintptr, fn func() error) error {
	if err := fwpmTransactionBegin0(handle, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	if err := fn(); err != nil {
		_ = fwpmTransactionAbort0(handle)
		return err
	}
	if err := fwpmTransactionCommit0(handle); err != nil {
		_ = fwpmTransactionAbort0(handle)
		return fmt.Errorf("FwpmTransactionCommit0: %w", err)
	}
	return nil
}

func wfpError(code uintptr) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("WFP 0x%08X: %w", uint32(code), syscall.Errno(code))
}

func fwpmEngineOpen0(serverName *uint16, authnService uint32, authIdentity *uintptr, session *fwpmSession0, engineHandle unsafe.Pointer) error {
	r1, _, _ := procFwpmEngineOpen0.Call(
		uintptr(unsafe.Pointer(serverName)),
		uintptr(authnService),
		uintptr(unsafe.Pointer(authIdentity)),
		uintptr(unsafe.Pointer(session)),
		uintptr(engineHandle),
	)
	return wfpError(r1)
}

func fwpmEngineClose0(engineHandle uintptr) error {
	r1, _, _ := procFwpmEngineClose0.Call(engineHandle)
	return wfpError(r1)
}

func fwpmProviderAdd0(engineHandle uintptr, provider *fwpmProvider0) error {
	r1, _, _ := procFwpmProviderAdd0.Call(engineHandle, uintptr(unsafe.Pointer(provider)), 0)
	return wfpError(r1)
}

func fwpmSubLayerAdd0(engineHandle uintptr, subLayer *fwpmSublayer0) error {
	r1, _, _ := procFwpmSubLayerAdd0.Call(engineHandle, uintptr(unsafe.Pointer(subLayer)), 0)
	return wfpError(r1)
}

func fwpmFilterAdd0(engineHandle uintptr, filter *fwpmFilter0, id *uint64) error {
	r1, _, _ := procFwpmFilterAdd0.Call(engineHandle, uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(id)))
	return wfpError(r1)
}

func fwpmFilterDeleteById0(engineHandle uintptr, id uint64) error {
	r1, _, _ := procFwpmFilterDeleteById0.Call(engineHandle, uintptr(id))
	return wfpError(r1)
}

func fwpmTransactionBegin0(engineHandle uintptr, flags uint32) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(engineHandle, uintptr(flags))
	return wfpError(r1)
}

func fwpmTransactionCommit0(engineHandle uintptr) error {
	r1, _, _ := procFwpmTransactionCommit0.Call(engineHandle)
	return wfpError(r1)
}

func fwpmTransactionAbort0(engineHandle uintptr) error {
	r1, _, _ := procFwpmTransactionAbort0.Call(engineHandle)
	return wfpError(r1)
}

func fwpmGetAppIdFromFileName0(fileName *uint16, appID unsafe.Pointer) error {
	r1, _, _ := procFwpmGetAppIdFromFile0.Call(uintptr(unsafe.Pointer(fileName)), uintptr(appID))
	return wfpError(r1)
}

func fwpmFreeMemory0(p unsafe.Pointer) {
	_, _, _ = procFwpmFreeMemory0.Call(uintptr(p))
}
