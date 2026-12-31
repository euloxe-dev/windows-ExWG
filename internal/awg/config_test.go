package awg

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
const testPeerKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

func configWith(extra string) string {
	return `[Interface]
PrivateKey = ` + testKey + `
Address = 10.10.0.2/32
Jc = 6
Jmin = 10
Jmax = 80
S1 = 76
S2 = 47
S3 = 33
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
` + extra + `

[Peer]
PublicKey = ` + testPeerKey + `
PresharedKey = ` + testKey + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`
}

func TestDetectsSupportedGenerations(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		version Version
	}{
		{name: "2.1", version: Version21},
		{name: "3.0", extra: "HeaderProtectionKey = " + testKey, version: Version30},
		{name: "3.1", extra: "HeaderProtectionKey = " + testKey + "\nRandomTrailers = on\nDisableCookies = on", version: Version31},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Parse(configWith(test.extra))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Version != test.version {
				t.Fatalf("got %s, want %s", cfg.Version, test.version)
			}
		})
	}
}

func TestRejectsCommandHooks(t *testing.T) {
	_, err := Parse(strings.Replace(configWith(""), "Address = 10.10.0.2/32", "Address = 10.10.0.2/32\nPostUp = calc.exe", 1))
	if err == nil || !strings.Contains(err.Error(), "PostUp") {
		t.Fatalf("expected PostUp rejection, got %v", err)
	}
}

func TestHeaderProtectionRequiresPadding(t *testing.T) {
	_, err := Parse(strings.Replace(configWith("HeaderProtectionKey = "+testKey), "S4 = 12", "S4 = 8", 1))
	if err == nil || !strings.Contains(err.Error(), "S4") {
		t.Fatalf("expected S4 validation error, got %v", err)
	}
}

func TestUnknownFieldRejectedByOfficialParser(t *testing.T) {
	_, err := Parse(configWith("FutureAwgField = enabled"))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "futureawgfield") {
		t.Fatalf("expected official parser rejection, got %v", err)
	}
}

func TestSplitRoutingUsesHalfDefaultRoutesAndPreventsIPv6Leak(t *testing.T) {
	cfg, err := Parse(configWith(""))
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := cfg.ForSplitRouting()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rewritten, "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1") {
		t.Fatalf("IPv4 split routes missing:\n%s", rewritten)
	}
	if !strings.Contains(rewritten, "::/1, 8000::/1") {
		t.Fatal("IPv6 must be captured fail-closed even when the peer has no IPv6 address")
	}
}

func TestSplitRoutingIncludesIPv6WithTunnelAddress(t *testing.T) {
	raw := strings.Replace(configWith(""), "Address = 10.10.0.2/32", "Address = 10.10.0.2/32, fd00::2/128", 1)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := cfg.ForSplitRouting()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rewritten, "::/1, 8000::/1") {
		t.Fatalf("IPv6 split routes missing:\n%s", rewritten)
	}
}

func TestSplitRoutingStripsInterfaceDNS(t *testing.T) {
	cfg, err := Parse(configWith("DNS = 1.1.1.1, 2606:4700:4700::1111"))
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := cfg.ForSplitRouting()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(rewritten), "dns =") {
		t.Fatalf("expected runtime split config to omit [Interface] DNS, got:\n%s", rewritten)
	}
	if !strings.Contains(cfg.Raw, "2606:4700:4700::1111") {
		t.Fatal("original Config.Raw must remain untouched")
	}
}

func TestConfigDNSAndAddressHelpers(t *testing.T) {
	t.Run("nil receiver is safe", func(t *testing.T) {
		var cfg *Config
		if len(cfg.DNSServers()) != 0 || len(cfg.TunnelDNSServers()) != 0 || cfg.HasIPv6Address() || cfg.TunnelIPv4().IsValid() || cfg.PersistentKeepalive() != 0 {
			t.Fatal("nil Config helpers must return zero values")
		}
	})

	t.Run("IPv4-only config parses DNS dedupes ignores search domains and filters IPv6", func(t *testing.T) {
		cfg, err := Parse(configWith("DNS = 10.66.64.1, corp.local, 1.1.1.1, 10.66.64.1, 2606:4700:4700::1111"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.HasIPv6Address() {
			t.Fatal("IPv4-only config must report HasIPv6Address=false")
		}
		if got := cfg.TunnelIPv4(); got != netip.MustParseAddr("10.10.0.2") {
			t.Fatalf("TunnelIPv4 = %v, want 10.10.0.2", got)
		}
		wantAll := []netip.Addr{
			netip.MustParseAddr("10.66.64.1"),
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		}
		if got := cfg.DNSServers(); !slices.Equal(got, wantAll) {
			t.Fatalf("DNSServers = %v, want %v", got, wantAll)
		}
		wantTunnel := []netip.Addr{
			netip.MustParseAddr("10.66.64.1"),
			netip.MustParseAddr("1.1.1.1"),
		}
		if got := cfg.TunnelDNSServers(); !slices.Equal(got, wantTunnel) {
			t.Fatalf("TunnelDNSServers = %v, want %v", got, wantTunnel)
		}
		if got := cfg.PersistentKeepalive(); got != 25*time.Second {
			t.Fatalf("PersistentKeepalive = %s, want 25s", got)
		}
	})

	t.Run("dual-stack config keeps IPv6 DNS servers", func(t *testing.T) {
		raw := strings.Replace(configWith("DNS = 10.66.64.1, 2606:4700:4700::1111"), "Address = 10.10.0.2/32", "Address = 10.10.0.2/32, fd00::2/128", 1)
		cfg, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.HasIPv6Address() {
			t.Fatal("dual-stack ULA config must report HasIPv6Address=true")
		}
		wantTunnel := []netip.Addr{
			netip.MustParseAddr("10.66.64.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		}
		if got := cfg.TunnelDNSServers(); !slices.Equal(got, wantTunnel) {
			t.Fatalf("TunnelDNSServers = %v, want %v", got, wantTunnel)
		}
	})

	t.Run("link-local IPv6 does not count as routable IPv6 address and unmaps IPv4-in-IPv6 DNS", func(t *testing.T) {
		cfg := &Config{
			Interface: Section{
				Name: "Interface",
				Fields: map[string]Field{
					"address": {Name: "Address", Value: "fe80::1/64, 10.10.0.9/32"},
					"dns":     {Name: "DNS", Value: "::ffff:10.66.64.1, 10.66.64.1, 127.0.0.1, 0.0.0.0"},
				},
			},
			Peers: []Section{{
				Name:   "Peer",
				Fields: map[string]Field{"persistentkeepalive": {Name: "PersistentKeepalive", Value: "0"}},
			}},
		}
		if cfg.HasIPv6Address() {
			t.Fatal("link-local fe80::1 must not count as routable IPv6")
		}
		if got := cfg.TunnelIPv4(); got != netip.MustParseAddr("10.10.0.9") {
			t.Fatalf("TunnelIPv4 = %v, want 10.10.0.9", got)
		}
		wantTunnel := []netip.Addr{netip.MustParseAddr("10.66.64.1")}
		if got := cfg.TunnelDNSServers(); !slices.Equal(got, wantTunnel) {
			t.Fatalf("TunnelDNSServers = %v, want %v", got, wantTunnel)
		}
		if got := cfg.PersistentKeepalive(); got != 0 {
			t.Fatalf("PersistentKeepalive = %s, want 0", got)
		}
	})

	t.Run("absent PersistentKeepalive returns 0", func(t *testing.T) {
		raw := strings.Replace(configWith(""), "PersistentKeepalive = 25\n", "", 1)
		cfg, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.PersistentKeepalive(); got != 0 {
			t.Fatalf("PersistentKeepalive = %s, want 0", got)
		}
	})
}
