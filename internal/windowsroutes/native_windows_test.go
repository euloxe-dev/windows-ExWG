//go:build windows

package windowsroutes

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"nexusclient/internal/routing"
)

func TestIsManagedHostRoute(t *testing.T) {
	managedV4 := windows.MibIpForwardRow2{
		Protocol: windows.MIB_IPPROTO_NETMGMT,
		Metric:   3,
		DestinationPrefix: windows.IpAddressPrefix{
			Prefix:       rawAddress(netip.MustParseAddr("140.82.121.4")),
			PrefixLength: 32,
		},
	}
	if !isManagedHostRoute(managedV4) {
		t.Fatal("expected managed IPv4 /32 route to match")
	}

	splitDefault := managedV4
	splitDefault.DestinationPrefix.PrefixLength = 1
	if isManagedHostRoute(splitDefault) {
		t.Fatal("non-host route must not match isManagedHostRoute")
	}

	loopback := managedV4
	loopback.DestinationPrefix.Prefix = rawAddress(netip.MustParseAddr("127.0.0.1"))
	if isManagedHostRoute(loopback) {
		t.Fatal("loopback route must not match isManagedHostRoute")
	}

	otherMetric := managedV4
	otherMetric.Metric = 25
	if isManagedHostRoute(otherMetric) {
		t.Fatal("route with non-Ex WG metric must not match")
	}
}

func TestRawAddressRoundTrip(t *testing.T) {
	tests := []netip.Addr{
		netip.MustParseAddr("10.66.66.81"),
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("2001:db8::42"),
		netip.MustParseAddr("fe80::1%12"),
	}
	for _, address := range tests {
		if actual := addressFromRaw(rawAddress(address)); actual != address {
			t.Fatalf("round trip for %s returned %s", address, actual)
		}
	}
}

func TestDirectIPv6WithoutPhysicalGatewayIsReportedAsUnavailable(t *testing.T) {
	_, _, err := routeTarget(gatewayInfo{TunnelIndex: 7}, routing.ActionDirect, netip.MustParseAddr("2001:db8::42"))
	if !errors.Is(err, routing.ErrDirectIPv6Unavailable) {
		t.Fatalf("routeTarget error = %v, want ErrDirectIPv6Unavailable", err)
	}
}

func TestProxyIPv6WithoutTunnelIPv6IsReportedAsUnavailable(t *testing.T) {
	_, _, err := routeTarget(gatewayInfo{TunnelIndex: 7, TunnelIPv6Disabled: true}, routing.ActionProxy, netip.MustParseAddr("2001:db8::42"))
	if !errors.Is(err, routing.ErrDirectIPv6Unavailable) {
		t.Fatalf("routeTarget error = %v, want ErrDirectIPv6Unavailable", err)
	}
}

func TestBestRouteIndexLoopback(t *testing.T) {
	index, err := BestRouteIndex(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Skipf("Windows compatibility layer does not expose GetBestRoute2: %v", err)
	}
	if index == 0 {
		t.Fatal("GetBestRoute2 returned an empty interface index")
	}
}

func TestInterfaceByAliasMarksMissingInterface(t *testing.T) {
	_, err := InterfaceByAlias("Ex WG test interface that must not exist")
	if !errors.Is(err, ErrInterfaceNotFound) {
		t.Fatalf("InterfaceByAlias error = %v, want ErrInterfaceNotFound", err)
	}
}

func TestPurgeRoutesDropsNonMatchingLeasesImmediately(t *testing.T) {
	keptProxy := netip.MustParseAddr("8.8.8.8")
	switchedAction := netip.MustParseAddr("1.1.1.1")
	directSite := netip.MustParseAddr("5.255.255.77")
	directV6 := netip.MustParseAddr("2a02:6b8::2:242")
	staleProxy := netip.MustParseAddr("142.250.74.14")

	removed := make(map[netip.Addr]int)
	manager := &Manager{
		leases: map[netip.Addr]lease{
			keptProxy:      {action: routing.ActionProxy, interfaceIndex: 10, expires: time.Now().Add(time.Hour)},
			switchedAction: {action: routing.ActionDirect, interfaceIndex: 5, expires: time.Now().Add(time.Hour)},
			directSite:     {action: routing.ActionDirect, interfaceIndex: 5, expires: time.Now().Add(time.Hour)},
			directV6:       {action: routing.ActionDirect, interfaceIndex: 5, expires: time.Now().Add(time.Hour)},
			staleProxy:     {action: routing.ActionProxy, interfaceIndex: 10, expires: time.Now().Add(time.Hour)},
		},
		removeRoutesFunc: func(_ context.Context, addr netip.Addr, keepInterface int) error {
			removed[addr] = keepInterface
			return nil
		},
	}

	keep := map[routing.Action][]netip.Addr{
		routing.ActionProxy: {keptProxy, switchedAction},
	}
	if err := manager.PurgeRoutes(context.Background(), keep); err != nil {
		t.Fatalf("PurgeRoutes failed: %v", err)
	}

	if _, wasRemoved := removed[keptProxy]; wasRemoved {
		t.Fatal("matching (address, action) lease must be preserved")
	}
	for _, wantRemoved := range []netip.Addr{switchedAction, directSite, directV6, staleProxy} {
		keepIdx, ok := removed[wantRemoved]
		if !ok {
			t.Errorf("expected %s to be purged immediately", wantRemoved)
		}
		if keepIdx != 0 {
			t.Errorf("expected keepInterfaceIndex=0 for %s, got %d", wantRemoved, keepIdx)
		}
		if _, stillTracked := manager.leases[wantRemoved]; stillTracked {
			t.Errorf("expected %s to be deleted from leases", wantRemoved)
		}
	}
	if len(manager.leases) != 1 {
		t.Fatalf("expected only keptProxy in leases, got %#v", manager.leases)
	}
}

func TestPurgeRoutesKeepsLeaseOnDeleteError(t *testing.T) {
	failAddr := netip.MustParseAddr("5.255.255.77")
	okAddr := netip.MustParseAddr("77.88.8.8")
	deleteErr := errors.New("access denied")

	manager := &Manager{
		leases: map[netip.Addr]lease{
			failAddr: {action: routing.ActionDirect, interfaceIndex: 5, expires: time.Now().Add(time.Hour)},
			okAddr:   {action: routing.ActionDirect, interfaceIndex: 5, expires: time.Now().Add(time.Hour)},
		},
		removeRoutesFunc: func(_ context.Context, addr netip.Addr, _ int) error {
			if addr == failAddr {
				return deleteErr
			}
			return nil
		},
	}

	err := manager.PurgeRoutes(context.Background(), nil)
	if !errors.Is(err, deleteErr) {
		t.Fatalf("expected deleteErr, got %v", err)
	}
	if _, kept := manager.leases[failAddr]; !kept {
		t.Fatal("failed purge must retain lease for retry/cleanup")
	}
	if _, removed := manager.leases[okAddr]; removed {
		t.Fatal("successful purge must remove lease even when another address failed")
	}
}
