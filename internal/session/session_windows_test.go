//go:build windows

package session

import (
	"net/netip"
	"testing"
	"time"

	"nexusclient/internal/routing"
)

func TestLoadRoutingOrFallbackStartsWithoutCache(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	cache, err := routing.NewCache("missing-cache")
	if err != nil {
		t.Fatal(err)
	}
	profile, matcher, _, updatedAt, fallback, err := loadRoutingOrFallback(cache, "https://routing.example/profile", "direct apple.com")
	if err != nil {
		t.Fatal(err)
	}
	if !fallback || !updatedAt.Equal(time.Time{}) || !bool(profile.GlobalProxy) {
		t.Fatalf("fallback=%t updatedAt=%v globalProxy=%t", fallback, updatedAt, profile.GlobalProxy)
	}
	if got := matcher.Domain("apple.com"); got != routing.ActionDirect {
		t.Fatalf("apple.com=%s, want direct", got)
	}
}

func TestCompileFallbackRoutingKeepsLocalRulesAndDefaultsToProxy(t *testing.T) {
	input := "direct apple.com\nblock 203.0.113.7\ndns-proxy https://dns.google/dns-query 8.8.8.8"
	profile, matcher, overrides, skipped, err := compileFallbackRouting(input)
	if err != nil {
		t.Fatal(err)
	}
	if !bool(profile.GlobalProxy) || skipped != 0 {
		t.Fatalf("globalProxy=%t skipped=%d", profile.GlobalProxy, skipped)
	}
	if got := matcher.Domain("apple.com"); got != routing.ActionDirect {
		t.Fatalf("apple.com=%s, want direct", got)
	}
	if got := matcher.IP(netip.MustParseAddr("203.0.113.7")); got != routing.ActionBlock {
		t.Fatalf("203.0.113.7=%s, want block", got)
	}
	if got := matcher.Domain("example.net"); got != routing.ActionProxy {
		t.Fatalf("default=%s, want proxy", got)
	}
	if got := overrides.DNS["dns-proxy"]; len(got) != 1 || got[0] != "https://dns.google/dns-query 8.8.8.8" {
		t.Fatalf("dns-proxy=%v", got)
	}
}

func TestCompileFallbackRoutingSkipsOnlyGeoRules(t *testing.T) {
	input := "proxy geosite:apple\ndirect geoip:private\nblock ads.example"
	_, matcher, _, skipped, err := compileFallbackRouting(input)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 {
		t.Fatalf("skipped=%d, want 2", skipped)
	}
	if got := matcher.Domain("ads.example"); got != routing.ActionBlock {
		t.Fatalf("ads.example=%s, want block", got)
	}
}

func TestCompileFallbackRoutingRejectsInvalidLocalRule(t *testing.T) {
	if _, _, _, _, err := compileFallbackRouting("teleport example.com"); err == nil {
		t.Fatal("invalid local action was accepted")
	}
}

func TestLoadSessionRoutingFullTunnelWorksWithoutCacheAndForcesProxy(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	cache, err := routing.NewCache("missing-full-tunnel-cache")
	if err != nil {
		t.Fatal(err)
	}
	overridesInput := "direct domain:ru\ndirect apple.com\ndirect 192.168.0.0/16\nblock ads.example\ndns-direct 77.88.8.8\ndns-proxy https://dns.quad9.net/dns-query 9.9.9.9"
	profile, matcher, overrides, updatedAt, fallback, err := loadSessionRouting(cache, "https://routing.example/profile", overridesInput, true)
	if err != nil {
		t.Fatalf("Full Tunnel must start without cache: %v", err)
	}
	if fallback {
		t.Fatal("Full Tunnel must not report fallback=true")
	}
	if !updatedAt.IsZero() {
		t.Fatalf("expected zero updatedAt, got %v", updatedAt)
	}
	if !matcher.IsFullTunnel() {
		t.Fatal("expected matcher.IsFullTunnel() == true")
	}
	if profile.Name != "Full Tunnel (TUN)" || !bool(profile.GlobalProxy) || profile.DomainStrategy != "AsIs" {
		t.Fatalf("unexpected Full Tunnel profile: %#v", profile)
	}
	for _, domain := range []string{"gosuslugi.ru", "apple.com", "ads.example", "пример.рф"} {
		if got := matcher.Domain(domain); got != routing.ActionProxy {
			t.Errorf("Domain(%q) = %s, want proxy", domain, got)
		}
	}
	if got := matcher.IP(netip.MustParseAddr("192.168.1.1")); got != routing.ActionProxy {
		t.Fatalf("IP(192.168.1.1) = %s, want proxy", got)
	}
	if got := overrides.DNS["dns-proxy"]; len(got) != 1 || got[0] != "https://dns.quad9.net/dns-query 9.9.9.9" {
		t.Fatalf("dns-proxy override = %#v", got)
	}
	if _, hasDirect := overrides.DNS["dns-direct"]; hasDirect {
		t.Fatalf("dns-direct must be discarded in Full Tunnel: %#v", overrides.DNS)
	}
	if len(overrides.DirectSites) != 0 || len(overrides.DirectIP) != 0 || len(overrides.BlockSites) != 0 {
		t.Fatalf("non-DNS overrides must be discarded in Full Tunnel: %#v", overrides)
	}
}

func TestLoadSessionRoutingFullTunnelBorrowsRemoteDNSFromCache(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	source := "https://routing.example/profile"
	cache, err := routing.NewCache("cached-full-tunnel")
	if err != nil {
		t.Fatal(err)
	}
	base := &routing.Profile{
		Name:            "CachedSplit",
		GlobalProxy:     true,
		RemoteDNSType:   "doh",
		RemoteDNSDomain: "dns.quad9.net",
		RemoteDNSIP:     "9.9.9.9",
		DomesticDNSIP:   "77.88.8.8",
		DirectSites:     []string{"domain:ru"},
		BlockSites:      []string{"domain:ads.example"},
		DNSHosts:        map[string]string{"bank.ru": "198.51.100.5"},
	}
	if err := cache.Store(source, time.Now().Round(time.Second), &routing.Bundle{Profile: base}); err != nil {
		t.Fatal(err)
	}

	profile, matcher, _, _, fallback, err := loadSessionRouting(cache, source, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if fallback || !matcher.IsFullTunnel() {
		t.Fatalf("fallback=%t isFullTunnel=%t", fallback, matcher.IsFullTunnel())
	}
	if profile.RemoteDNSType != "doh" || profile.RemoteDNSDomain != "dns.quad9.net" || profile.RemoteDNSIP != "9.9.9.9" {
		t.Fatalf("expected RemoteDNS borrowed from cached profile, got %#v", profile)
	}
	if len(profile.DirectSites) != 0 || len(profile.BlockSites) != 0 || len(profile.DNSHosts) != 0 {
		t.Fatalf("expected Split rules and DNSHosts stripped in Full Tunnel, got %#v", profile)
	}
}

func TestLoadSessionRoutingSplitDelegatesToSplitLoader(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	cache, err := routing.NewCache("split-delegate")
	if err != nil {
		t.Fatal(err)
	}
	_, matcher, _, _, fallback, err := loadSessionRouting(cache, "https://routing.example/profile", "direct apple.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if !fallback || matcher.IsFullTunnel() {
		t.Fatalf("expected Split fallback mode, got fallback=%t fullTunnel=%t", fallback, matcher.IsFullTunnel())
	}
	if got := matcher.Domain("apple.com"); got != routing.ActionDirect {
		t.Fatalf("apple.com = %s, want direct", got)
	}
}
