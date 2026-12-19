//go:build windows

package windowsroutes

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"nexusclient/internal/debuglog"
)

const (
	mibTCPStateSynSent   uint32 = 3
	mibTCPStateSynRcvd   uint32 = 4
	mibTCPStateEstab     uint32 = 5
	mibTCPStateDeleteTCB uint32 = 12
)

var (
	getTCPTableProc = ipHelperDLL.NewProc("GetTcpTable")
	setTCPEntryProc = ipHelperDLL.NewProc("SetTcpEntry")
)

// mibTCPRow matches Win32 MIB_TCPROW (tcpmib.h, 20 bytes).
type mibTCPRow struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
}

func ipv4FromMIBAddr(raw uint32) netip.Addr {
	var octets [4]byte
	binary.LittleEndian.PutUint32(octets[:], raw)
	return netip.AddrFrom4(octets)
}

func shouldResetTCPConnection(state uint32, local, remote netip.Addr, tunnelAddrs map[netip.Addr]bool) bool {
	if state != mibTCPStateEstab && state != mibTCPStateSynSent && state != mibTCPStateSynRcvd {
		return false
	}
	local = local.Unmap()
	remote = remote.Unmap()
	if !local.IsValid() || local.IsUnspecified() || local.IsLoopback() || tunnelAddrs[local] {
		return false
	}
	if !remote.IsValid() || !remote.IsGlobalUnicast() || remote.IsPrivate() || remote.IsLoopback() || remote.IsLinkLocalUnicast() || remote.IsMulticast() {
		return false
	}
	return true
}

func interfaceIPv4Addresses(index int) map[netip.Addr]bool {
	result := make(map[netip.Addr]bool)
	if index <= 0 {
		return result
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return result
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return result
	}
	for _, raw := range addrs {
		ipNet, ok := raw.(*net.IPNet)
		if !ok || ipNet == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
			addr = addr.Unmap()
			if addr.Is4() {
				result[addr] = true
			}
		}
	}
	return result
}

// resetNonTunnelPublicTCP terminates pre-existing IPv4 TCP connections bound
// to physical NIC addresses whose remote peer is a public internet IP. LAN,
// loopback, and tunnel-bound sockets are never touched.
func resetNonTunnelPublicTCP(tunnelIndex int) (int, error) {
	tunnelAddrs := interfaceIPv4Addresses(tunnelIndex)
	if len(tunnelAddrs) == 0 {
		// Safety guard: never drop connections if tunnel IPs cannot be verified.
		return 0, nil
	}

	var buf []byte
	var size uint32
	var tableErr error
	for attempt := 0; attempt < 4; attempt++ {
		var ptr uintptr
		if len(buf) > 0 {
			ptr = uintptr(unsafe.Pointer(&buf[0]))
		}
		r1, _, _ := getTCPTableProc.Call(ptr, uintptr(unsafe.Pointer(&size)), 0)
		if r1 == 0 {
			tableErr = nil
			break
		}
		if syscall.Errno(r1) == windows.ERROR_INSUFFICIENT_BUFFER && size > 0 {
			buf = make([]byte, size+1024)
			size = uint32(len(buf))
			tableErr = syscall.Errno(r1)
			continue
		}
		return 0, fmt.Errorf("GetTcpTable: %w", syscall.Errno(r1))
	}
	if tableErr != nil || len(buf) < 4 {
		return 0, tableErr
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	const rowSize = uint32(unsafe.Sizeof(mibTCPRow{}))
	if uint64(4)+uint64(numEntries)*uint64(rowSize) > uint64(len(buf)) {
		return 0, fmt.Errorf("GetTcpTable: truncated buffer (entries=%d bytes=%d)", numEntries, len(buf))
	}

	resetCount := 0
	for i := uint32(0); i < numEntries; i++ {
		offset := 4 + i*rowSize
		row := *(*mibTCPRow)(unsafe.Pointer(&buf[offset]))
		local := ipv4FromMIBAddr(row.LocalAddr)
		remote := ipv4FromMIBAddr(row.RemoteAddr)
		if !shouldResetTCPConnection(row.State, local, remote, tunnelAddrs) {
			continue
		}
		deleteRow := row
		deleteRow.State = mibTCPStateDeleteTCB
		r1, _, _ := setTCPEntryProc.Call(uintptr(unsafe.Pointer(&deleteRow)))
		if r1 == 0 {
			resetCount++
			debuglog.Event("tcp.resetNonTunnel", "local=%s remote=%s", local, remote)
		}
	}
	if resetCount > 0 {
		debuglog.Event("tcp.resetNonTunnel.summary", "reset=%d", resetCount)
	}
	return resetCount, nil
}
