//go:build windows

package tunnel

import (
	"strings"
	"testing"
	"time"
)

func TestParseRuntimeStatsReadsKeepaliveAndRedactsKeys(t *testing.T) {
	uapi := strings.Join([]string{
		"private_key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"listen_port=51820",
		"public_key=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		"preshared_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"persistent_keepalive_interval=25",
		"last_handshake_time_sec=1700000000",
		"last_handshake_time_nsec=500",
		"rx_bytes=4096",
		"tx_bytes=2048",
		"errno=0",
		"",
	}, "\n")

	stats, err := parseRuntimeStats(strings.NewReader(uapi))
	if err != nil {
		t.Fatalf("parseRuntimeStats failed: %v", err)
	}
	if stats.Peers != 1 || stats.RX != 4096 || stats.TX != 2048 {
		t.Fatalf("unexpected stats counters: %+v", stats)
	}
	if stats.PersistentKeepalive != 25*time.Second {
		t.Fatalf("PersistentKeepalive = %s, want 25s", stats.PersistentKeepalive)
	}
	if !stats.LastHandshake.Equal(time.Unix(1700000000, 500)) {
		t.Fatalf("LastHandshake = %v, want %v", stats.LastHandshake, time.Unix(1700000000, 500))
	}
	if strings.Contains(stats.Raw, "00112233") || strings.Contains(stats.Raw, "ffeeddcc") || strings.Contains(stats.Raw, "aaaaaaa") {
		t.Fatalf("key material leaked into Raw:\n%s", stats.Raw)
	}
}
